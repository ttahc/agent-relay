#!/usr/bin/env python3
"""Same-task succession under the real local Service, no TCP/HTTP sockets."""
import base64,json,os,sys,tempfile,zipfile,importlib.util
from copy import deepcopy
from types import SimpleNamespace
from pathlib import Path
from verify_cold_service import ROOT,DIG,OBS,check,failed,clients,setup,bind,capability,command,register,control,claim_args,PROJECT,SKILL
from pool.task_views import handoff_remaining

def claim_current(person,tid):
    task=person.get("tasks/"+tid)["task"]
    return person.post("claim",task_id=tid,version=task["version"],scope_version=task["scope_version"],execution_protocol=5)

def new_task(admin,reader,title):
    result=register(admin,"reviewer",title=title,criteria=["ready","format"])
    tid=result["task_id"]
    control(admin,"task-publish",reader.get("tasks/"+tid)["task"])
    return tid

def seal_return(person,reviewer,receipt,raw,criterion,reason):
    sealed=person.post("deliver-files",**claim_args(receipt),
                        files=[{"name":"output.md","content":base64.b64encode(raw).decode()}],
                        stop_evidence="isolated synthetic actor completed and stopped")
    rev,record=next(reversed(sealed["claim"]["deliveries"].items()))
    manifest=record["manifest"]
    output=manifest["path"].rsplit("/",1)[0]+"/output.md"
    reviewer.post("return",claim_id=sealed["claim"]["claim_id"],revision=rev,
                  manifest_sha256=manifest["sha256"],criterion=criterion,criteria=[criterion],reason=reason)
    return manifest,output

def finish_handoff(person,tid,note):
    current=person.get("tasks/"+tid)["claims"][-1]
    return person.post("handoff",**claim_args({"claim":current}),notes=note,stop_evidence="synthetic producer stopped")

def detail(person,tid):
    if person.authenticate()!=person.actor: raise RuntimeError("unverified test credential")
    return person.service.read(person.actor,"detail",tid)

def pending(detail_view):
    return {(i["criterion"],i["description"]) for i in detail_view["items"] if i["status"]=="unresolved" and i["required"]}

def goals(view):
    return {(i["criterion"],i["description"]) for i in view["handoff_remaining"]}

def permitted_fields(rows):
    fields={"item_id","criterion","description","kind","status","required","source_claim_id","source_revision","manifest_sha256"}
    return all(set(row)==fields and row["required"] is True and row["status"]=="unresolved" for row in rows)

def isolated_negative_projection(service,tid,refs,expected):
    snap=service.snapshot()
    raw=snap["state"]
    check("snapshot projection exact before pure controls",goals({"handoff_remaining":handoff_remaining(raw,raw["tasks"][tid],refs)})==expected)
    for name,mutator in (
        ("nonrequired",lambda st,i:i.update(required=False)),
        ("resolved",lambda st,i:i.update(status="resolved")),
        ("other_holder",lambda st,i:i.update(holder="other-task")),
        ("wrong_manifest",lambda st,i:st["acceptances"][i["source_record"]].update(manifest_sha256="0"*64)),
        ("wrong_source_revision",lambda st,i:st["acceptances"][i["source_record"]].update(revision="wrong")),
        ("old_review_scope",lambda st,i:st["acceptances"][i["source_record"]].update(scope_version=0)),
        ("wrong_source_check",lambda st,i:st["acceptances"][i["source_record"]].update(checks=[])),
    ):
        changed=deepcopy(raw)
        for item in changed["items"].values():
            if item["source_task"]==tid:mutator(changed,item)
        check("pure rejected "+name,handoff_remaining(changed,changed["tasks"][tid],refs)==[])
    check("pure controls did not change ledger snapshot",service.snapshot()==snap)

def run():
    parent=Path(os.environ.get("TASKPOOL_VERIFY_TMP",ROOT/".state"));parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="chain-") as td:
        project=Path(td)
        with zipfile.ZipFile(ROOT/"dist/task-pool-local.zip") as z:z.extractall(project)
        initial,tokens,password=setup(project)
        check("actual ext4 qualification",initial["qualification_passed"]==33)
        service,admin,a,b,reviewer,c=clients(project,tokens,password)
        try:
            bind(admin,"worker-a","executor");bind(admin,"worker-b","executor");bind(admin,"worker-c","executor");bind(admin,"reviewer","receiver")
            for p in (a,b,c):capability(p,p.actor)
        finally:service.close()
        migrated=command(project,"security-migrate","--target","5","--request-id","chain-fixture-security")
        check("schema5 migration",migrated["security_schema"]==5)
        service,admin,a,b,reviewer,c=clients(project,tokens,password)
        try:
            t1=new_task(admin,a,"Chain task")
            t2=new_task(admin,c,"Unrelated task")
            raw_a=b"synthetic A file\n";raw_b=b"synthetic B revision\n"
            reason_a="replace stale metadata in released document"
            reason_b="use specified fields in manifest format"
            receipt=claim_current(a,t1)
            ma,pa=seal_return(a,reviewer,receipt,raw_a,"ready",reason_a)
            finish_handoff(a,t1,"Prior files sealed; see recorded task requirements.") # deliberately does not repeat reviewer wording.
            t2claim=claim_current(c,t2)
            check("different-task active executor cannot read t1 prior file",failed(lambda:c.get_file(pa))[0]==404,status=404)
            check("unassigned same-project peer cannot read t1",failed(lambda:b.get_file(pa))[0]==404,status=404)
            bclaim=claim_current(b,t1)
            bv=b.get("tasks/"+t1)
            check("B obtains exactly A explicit handoff manifest",bv["handoff_deliveries"]==[ma] and b.get_file(pa)==raw_a,artifact_sha=DIG(raw_a))
            check("B web task detail actionable remaining item, no private raw review rows",pending(detail(b,t1))=={("ready",reason_a)} and bv["delivery_reviews"]==[])
            check("B API actionable goal matches web detail",goals(bv)==pending(detail(b,t1)) and permitted_fields(bv["handoff_remaining"]))
            check("other task active C sees no T1 derived goals",c.get("tasks/"+t1)["handoff_remaining"]==[])
            check("B cannot read unrelated task claim record",not any(x["claim_id"]==t2claim["claim"]["claim_id"] for x in b.get("tasks/"+t2)["claims"]))
            # B's return leaves A's unresolved work intact and adds a second explicit handoff.
            mb,pb=seal_return(b,reviewer,bclaim,raw_b,"format",reason_b)
            finish_handoff(b,t1,"Second revision files sealed; see recorded task requirements.")
            check("former B cannot read inherited A after handoff",failed(lambda:b.get_file(pa))[0]==404,status=404)
            check("former B sees no derived remaining goals",b.get("tasks/"+t1)["handoff_remaining"]==[])
            check("former B still reads own legitimate output",b.get_file(pb)==raw_b)
            check("before C claims t1 neither predecessor accessible",failed(lambda:c.get_file(pa))[0]==404 and failed(lambda:c.get_file(pb))[0]==404,status=404)
        finally:service.close()
        service,admin,a,b,reviewer,c=clients(project,tokens,password)
        try:
            cclaim=claim_current(c,t1)
            cv=c.get("tasks/"+t1)
            check("C reads both explicit same-scope handoffs after persisted restart",{x["path"] for x in cv["handoff_deliveries"]}=={ma["path"],mb["path"]} and c.get_file(pa)==raw_a and c.get_file(pb)==raw_b)
            check("C raw handoffs bind independent A and B manifests",len(cv["handoffs"])==2 and [json.loads(c.get_file(ref["path"]))["deliveries"] for ref in cv["handoffs"]]==[[ma],[mb]])
            check("prior A cannot read B output",failed(lambda:a.get_file(pb))[0]==404,status=404)
            check("C owns unrelated t2 but cannot expose that claim to B",not any(x["claim_id"]==t2claim["claim"]["claim_id"] for x in b.get("tasks/"+t2)["claims"]))
            check("C web task detail preserves both unresolved criteria without review rows",pending(detail(c,t1))=={("ready",reason_a),("format",reason_b)} and cv["delivery_reviews"]==[])
            expected={("ready",reason_a),("format",reason_b)}
            check("C API goals equal authorized web items",goals(cv)==expected==pending(detail(c,t1)) and permitted_fields(cv["handoff_remaining"]),projected_rows=2)
            check("C goals bind both exact manifest digests",{i["manifest_sha256"] for i in cv["handoff_remaining"]}=={ma["sha256"],mb["sha256"]})
            spec=importlib.util.spec_from_file_location("round_client_chain",ROOT/"ops/round-client.py")
            app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
            class Api:
                def call(self,route,token):
                    if token!=tokens["worker-c"]:raise AssertionError("wrong fixture credential")
                    return c.get(route)
            shown=app.SERVICE_COMMANDS["show"](SimpleNamespace(data={"token":tokens["worker-c"]}),Api(),SimpleNamespace(task=t1))
            check("actual client show returns goals without reviewer record",goals(shown)==expected and shown["delivery_reviews"]==[])
            isolated_negative_projection(service,t1,cv["handoff_deliveries"],expected)
            admin.post("project-grant",project_id=PROJECT,name="worker-c",roles=["observer"],resources=[],version=1)
            check("actual executor revoke clears goals and derived access",c.get("tasks/"+t1)["handoff_remaining"]==[] and failed(lambda:c.get_file(pa))[0]==404)
            admin.post("project-grant",project_id=PROJECT,name="worker-c",roles=["executor"],resources=[],version=2)
            check("actual permission restore recovers same goals",goals(c.get("tasks/"+t1))==expected)
            task=c.get("tasks/"+t1)["task"]
            reviewer.post("cancel",task_id=t1,version=task["version"],reason="synthetic requested cancellation")
            post=c.get("tasks/"+t1)
            check("cancel request closes derived predecessor access",post["task"]["cancel_requested"] and failed(lambda:c.get_file(pa))[0]==404 and failed(lambda:c.get_file(pb))[0]==404,status=404)
            check("cancel only affects selected task",c.get("tasks/"+t2)["claims"][-1]["L"]=="active")
            check("cancelled active claim has no derived goals",post["handoff_remaining"]==[])
            t3=new_task(admin,a,"Scope transition")
            m3,p3=seal_return(a,reviewer,claim_current(a,t3),b"scope bytes","ready","update outdated scope")
            finish_handoff(a,t3,"No duplicate notes")
            claim_current(b,t3)
            v3=b.get("tasks/"+t3)
            check("scope initial actionable goal exists",goals(v3)=={("ready","update outdated scope")})
            changed=control(admin,"task-scope",v3["task"],project_id=PROJECT,iteration={"goal":"new scope","previous":[],"next":[]},
                            delivery="new revision",requirements=[SKILL],review_mode="source",user_basis="",resources=[],dependencies=[])
            check("actual scope change clears goals and derived reads",changed["task"]["scope_version"]==v3["task"]["scope_version"]+1 and
                  b.get("tasks/"+t3)["handoff_remaining"]==[] and failed(lambda:b.get_file(p3))[0]==404)
            t4=new_task(admin,a,"Resolution condition")
            m4,p4=seal_return(a,reviewer,claim_current(a,t4),b"old task revision","ready","must replace old result")
            finish_handoff(a,t4,"No duplicate notes")
            b4=claim_current(b,t4)
            check("resolution initial actionable goal exists",goals(b.get("tasks/"+t4))=={("ready","must replace old result")})
            newraw=b"actual revised synthetic output"
            sealed=b.post("deliver-files",**claim_args(b4),files=[{"name":"output.md","content":base64.b64encode(newraw).decode()}])
            rev,deliver=next(reversed(sealed["claim"]["deliveries"].items()))
            newref=deliver["manifest"];newpath=newref["path"].rsplit("/",1)[0]+"/output.md"
            reviewer.post("review",claim_id=sealed["claim"]["claim_id"],revision=rev,manifest_sha256=newref["sha256"],
                          checks=[{"id":i,"path":newpath,"sha256":DIG(newraw),"note":"external reviewer actually checked synthetic bytes"} for i in ("ready","format")])
            done=b.get("tasks/"+t4)
            check("explicit external resolution clears goal while derived access remains",done["claims"][-1]["L"]=="active" and
                  done["handoff_deliveries"]==[m4] and done["handoff_remaining"]==[] and pending(detail(b,t4))==set() and b.get_file(p4)==b"old task revision")
        finally:service.close()
    print(json.dumps({"checks":len([i for i in OBS if i.get("passed")]),"observations":OBS},ensure_ascii=False),flush=True)

if __name__=="__main__":run()
