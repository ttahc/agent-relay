#!/usr/bin/env python3
"""Actual loopback HTTP smoke for same-scope authorized handoff retrieval and remaining goals."""
import base64,json,os,sys,tempfile,zipfile
from pathlib import Path
from urllib.parse import urlencode
from verify_cold_service import ROOT,DIG,setup
from verify_round import Browser,Client,browser_admin_api,bind
from verify_upgrade import capability,register,control,PROJECT
from verify import command,server,call,claim_args,check,CHECKS

def artifact(url,token,path):
    return call(url+"/artifact?"+urlencode({"path":path}),token,raw=True)

def auth(project,url,tokens,password):
    browser=Browser(url)
    browser.login("admin",password)
    browser.send("/")
    return (browser_admin_api(project,browser),*(Client(url,tokens[name]) for name in
             ("worker-a","worker-b","worker-c","reviewer")))

def claim(person,tid):
    task=person.get("tasks/"+tid)["task"]
    return person.post("claim",task_id=tid,version=task["version"],scope_version=task["scope_version"],execution_protocol=5)

def run():
    parent=Path(os.environ.get("TASKPOOL_VERIFY_TMP",ROOT/".state"));parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="http-handoff-") as temp:
        project=Path(temp)
        with zipfile.ZipFile(ROOT/"dist/task-pool-local.zip") as z:z.extractall(project)
        initial,tokens,password=setup(project)
        check("HTTP fixture qualified storage 33 checks",initial["qualification_passed"]==33)
        # Existing normal server lifecycle; no service or filesystem guard bypass.
        with server(project) as (_,url):
            admin,a,b,c,reviewer=auth(project,url,tokens,password)
            for worker,name in ((a,"worker-a"),(b,"worker-b"),(c,"worker-c")):
                bind(admin,name,"executor");capability(worker,name)
            bind(admin,"reviewer","receiver")
        migrated=command(project,"security-migrate","--target","5","--request-id","http-fixture-migrate")
        check("HTTP fixture migrated security schema 5",migrated["security_schema"]==5)
        with server(project) as (_,url):
            admin,a,b,c,reviewer=auth(project,url,tokens,password)
            tid=register(admin,"reviewer",title="Synthetic HTTP cold handoff",criteria=["ready","format"])["task_id"]
            control(admin,"task-publish",a.get("tasks/"+tid)["task"])
            first=claim(a,tid);raw=b"synthetic independent HTTP artifact\n"
            sealed=a.post("deliver-files",**claim_args(first),files=[{"name":"output.md","content":base64.b64encode(raw).decode()}],
                          stop_evidence="synthetic producer actually stopped")
            rev,record=next(reversed(sealed["claim"]["deliveries"].items()))
            ref=record["manifest"];path=ref["path"].rsplit("/",1)[0]+"/output.md"
            check("authorized HTTP reviewer reads exact output",artifact(url,tokens["reviewer"],path)==(200,raw))
            reason="replace stale metadata field"
            reviewer.post("return",claim_id=sealed["claim"]["claim_id"],revision=rev,manifest_sha256=ref["sha256"],
                          criterion="ready",criteria=["ready"],reason=reason)
            a.post("handoff",**claim_args({"claim":a.get("tasks/"+tid)["claims"][-1]}),
                   notes="Prior files sealed; see recorded required work.",stop_evidence="synthetic stopped")
            check("unassigned HTTP successor denied inherited file",artifact(url,tokens["worker-b"],path)[0]==404)
        # Restart actual process without carrying prior client memory.
        with server(project) as (_,url):
            admin,a,b,c,reviewer=auth(project,url,tokens,password)
            claim(b,tid);view=b.get("tasks/"+tid)
            status,mraw=artifact(url,tokens["worker-b"],ref["path"])
            check("HTTP successor reads exact previous manifest",status==200 and DIG(mraw)==ref["sha256"] and view["handoff_deliveries"]==[ref])
            check("HTTP successor recovers exact old bytes",artifact(url,tokens["worker-b"],path)==(200,raw))
            rows=view["handoff_remaining"]
            check("HTTP task detail provides required return goal",len(rows)==1 and rows[0]["criterion"]=="ready" and rows[0]["description"]==reason and rows[0]["manifest_sha256"]==ref["sha256"] and not view["delivery_reviews"])
            check("HTTP same-project third worker denied file and inherited goals",artifact(url,tokens["worker-c"],path)[0]==404 and c.get("tasks/"+tid)["handoff_remaining"]==[])
            print("HTTP_ARTIFACT_SHA256",DIG(raw),flush=True)
            admin.post("project-grant",project_id=PROJECT,name="worker-b",roles=["observer"],resources=[],version=1)
            check("HTTP role revoke removes inherited access and goals",artifact(url,tokens["worker-b"],path)[0]==404 and b.get("tasks/"+tid)["handoff_remaining"]==[])
    print("HTTP_HANDOFF_SMOKE",len(CHECKS),"checks passed",flush=True)

if __name__=="__main__":run()
