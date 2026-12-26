#!/usr/bin/env python3
"""Research: direct production Service + real ext4 ledger, no HTTP sockets."""
import base64, hashlib, json, os, sys, tempfile, zipfile, uuid, importlib.util
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from verify_round import bind
from verify_upgrade import register, control, claim, capability, PROJECT, SKILL
from verify import claim_args, command
from pool.service import Service
from pool.httpd import Server
from pool.packages import ClientError
from 协作存储 import Rejected

DIG=lambda raw:hashlib.sha256(raw).hexdigest()
OBS=[]
def check(name, value, **facts):
    OBS.append(dict(case=name,passed=bool(value),**facts))
    print(json.dumps(OBS[-1], ensure_ascii=False),flush=True)
    if not value: raise AssertionError(name)

class Direct:
    def __init__(self, service, actor, authenticate):
        self.service=service
        self.actor=actor
        self.authenticate=authenticate
        self.seq=0
    def post(self, action, expect=200, request=None, **payload):
        self.seq+=1
        rid=request or f"cold-{self.actor}-{uuid.uuid4().hex}"
        try:
            code, result=self.service.submit(self.actor,action,rid,dict(request_id=rid,**payload),authorize=self.authenticate)
        except ClientError as e:
            code,result=e.status,{"message":str(e)}
        if code!=expect: raise AssertionError((action,code,expect,result))
        return result
    def get(self, route):
        if self.authenticate()!=self.actor: raise ClientError("fixture credential not authenticated",401)
        return self.service.read(self.actor,"task",route.split("/",1)[1]) if route.startswith("tasks/") else self.service.read(self.actor,route)
    def get_file(self,path):
        if self.authenticate()!=self.actor: raise ClientError("fixture credential not authenticated",401)
        return self.service.read(self.actor,"artifact",path)

def failed(call):
    try:
        return None, call()
    except ClientError as exc:return exc.status, type(exc).__name__
    except (Rejected, OSError) as exc:return type(exc).__name__,type(exc).__name__

def clients(project, tokens, password):
    service=Service(project/".state/local")
    if not service.recover():raise RuntimeError("recover blocked")
    s=object.__new__(Server)
    s.service=service
    s.tokens=json.loads((project/".state/local/credentials.json").read_bytes())["tokens"]
    admin=Direct(service,"admin",lambda:"admin" if service.passwords.authenticate("admin",password) else None)
    worker=Direct(service,"worker-a",lambda:s.actor_for_token(tokens["worker-a"]))
    successor=Direct(service,"worker-b",lambda:s.actor_for_token(tokens["worker-b"]))
    reviewer=Direct(service,"reviewer",lambda:s.actor_for_token(tokens["reviewer"]))
    third=Direct(service,"worker-c",lambda:s.actor_for_token(tokens["worker-c"]))
    return service,admin,worker,successor,reviewer,third

def setup(project):
    initial=command(project,"init","--worker","worker-a","--worker","worker-b","--worker","worker-c","--receiver","reviewer","--authority","isolated research")
    tokens=json.loads(Path(initial["credentials"]).read_bytes())["tokens"]
    tokens["admin"]=command(project,"init-admin")["token"]
    brief=project/"brief.md"; brief.write_text("synthetic v3 input")
    for n in (1,2): command(project,"add-task","--request-id",f"cold-legacy-{n}","--title",f"Old {n}","--input",brief,"--criterion","ready")
    command(project,"upgrade-migrate","--upgrade","fixture-v2","--image","1"*64)
    command(project,"round-migrate","--upgrade","fixture-v3","--image","2"*64)
    password="Synthetic fixture only long passphrase! 2026"
    secret_file=project/"fixture-password"
    secret_file.write_text(password)
    try: command(project,"admin-recover","--request-id","fixture-admin-recover","--password-file",secret_file)
    finally: secret_file.unlink()
    command(project,"maintenance","off","--request-id","fixture-v3-open")
    return initial,tokens,password

def run():
    parent=Path(os.environ.get("TASKPOOL_VERIFY_TMP",ROOT/".state"))
    parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="cold-") as td:
        project=Path(td)
        with zipfile.ZipFile(ROOT/"dist/task-pool-local.zip") as z:z.extractall(project)
        initial,tokens,password=setup(project)
        print(json.dumps({"qualification_passed":initial.get("qualification_passed"),"backend":"ext4","python":sys.version.split()[0]}),flush=True)
        service,admin,worker,successor,reviewer,third=clients(project,tokens,password)
        try:
            bind(admin,"worker-a","executor");bind(admin,"worker-b","executor");bind(admin,"worker-c","executor");bind(admin,"reviewer","receiver")
            capability(worker,"worker-a");capability(successor,"worker-b")
            check("worker credentials matched",worker.authenticate()=="worker-a" and successor.authenticate()=="worker-b" and reviewer.authenticate()=="reviewer")
            # Current schema security migration is done through actual public CLI after closing service.
        finally:service.close()
        migrated=command(project,"security-migrate","--target","5","--request-id","cold-fixture-security")
        check("security-5 migration",migrated["security_schema"]==5,security_schema=migrated.get("security_schema"))
        service,admin,worker,successor,reviewer,third=clients(project,tokens,password)
        try:
            # Direct client uses real authenticated actor + explicit schema5 protocol.
            r=register(admin,"reviewer",criteria=["ready","format"])
            tid=r["task_id"]
            task=worker.get("tasks/"+tid)["task"]
            control(admin,"task-publish",task)
            task=worker.get("tasks/"+tid)["task"]
            receipt=worker.post("claim",task_id=tid,version=task["version"],scope_version=task["scope_version"],execution_protocol=5)
            raw=b"synthetic cold relay bytes\n"; sibling=b"synthetic sibling\n"
            files=[{"name":"output.md","content":base64.b64encode(raw).decode()},{"name":"sibling.md","content":base64.b64encode(sibling).decode()}]
            seal=worker.post("deliver-files",**claim_args(receipt),files=files,stop_evidence="synthetic producer completed and stopped")
            held=seal["claim"]; rev,record=next(reversed(held["deliveries"].items())); manifest=record["manifest"]
            output=manifest["path"].rsplit("/",1)[0]+"/output.md"; siblingpath=output.rsplit("/",1)[0]+"/sibling.md"
            c={"claim_id":held["claim_id"],"revision":rev,"manifest_sha256":record["manifest_sha256"]}
            checks=[{"id":i,"path":output,"sha256":DIG(raw),"note":"external synthetic checker confirmed exact bytes"} for i in ("ready","format")]
            check("receiver retrieves exact manifest and artifact",DIG(reviewer.get_file(manifest["path"]))==manifest["sha256"] and reviewer.get_file(output)==raw,manifest_sha=manifest["sha256"],artifact_sha=DIG(raw))
            check("producer retrieves exact bytes",worker.get_file(output)==raw)
            status,_=failed(lambda:successor.get_file(output))
            check("unassigned other worker denied",status==404,status=status)
            worker.post("review",403,**c,checks=checks)
            check("holder cannot independently review",True,status=403)
            reviewer.post("review",409,**{**c,"manifest_sha256":"0"*64},checks=checks)
            check("wrong manifest digest rejected",True,status=409)
            reviewer.post("review",400,**c,checks=[{**checks[0],"sha256":"0"*64},checks[1]])
            check("wrong actual artifact digest rejected",True,status=400)
            # Fault injection only on a new synthetic store; restore exact bytes before any positive review.
            disk=project/".state/local"/output
            backup=disk.read_bytes()
            disk.unlink()
            code,_=failed(lambda:reviewer.get_file(output))
            check("missing artifact cannot read",code is not None,exception=code)
            code,result=failed(lambda:reviewer.post("review",**c,checks=checks))
            check("missing artifact cannot review",code is not None or result is None,exception=code)
            disk.write_bytes(backup)
            disk.write_bytes(b"x"*len(backup))
            code,_=failed(lambda:reviewer.get_file(output))
            check("corrupted artifact cannot read",code is not None,exception=code)
            reviewer.post("review",409,**c,checks=checks)
            check("corrupted artifact review rejected",True,status=409)
            disk.write_bytes(backup)
            check("restored bytes recover",reviewer.get_file(output)==raw)
            # Return, preserve scope, hand off to another authenticated worker; no automatic rating.
            reviewer.post("return",**c,criterion="ready",criteria=["ready"],reason="external reviewer requires revised output")
            ret=worker.get("tasks/"+tid)
            check("return record exact revision/manifest/external reason",ret["delivery_reviews"][0]["manifest_sha256"]==manifest["sha256"] and ret["delivery_reviews"][0]["reason"]=="external reviewer requires revised output")
            current=ret["claims"][-1]
            handed=worker.post("handoff",**claim_args({"claim":current}),notes="Prepare alternative with external review; prior sealed bundle attached by reference",stop_evidence="synthetic producer stopped")
            # Close and reopen actual persisted service (not simply reread in same object).
        finally:service.close()
        service,admin,worker,successor,reviewer,third=clients(project,tokens,password)
        try:
            task=successor.get("tasks/"+tid)["task"]
            nextclaim=successor.post("claim",task_id=tid,version=task["version"],scope_version=task["scope_version"],execution_protocol=5)
            view=successor.get("tasks/"+tid)
            ref=view["handoffs"][-1]; data=json.loads(successor.get_file(ref["path"]))
            check("new holder reads persisted exact handoff with old manifest reference",DIG(successor.get_file(ref["path"]))==ref["sha256"] and manifest in data["deliveries"],handoff_sha=ref["sha256"])
            mstatus,mraw=failed(lambda:successor.get_file(manifest["path"]))
            astatus,araw=failed(lambda:successor.get_file(output))
            check("successor retrieves exact prior manifest and bytes",mstatus is None and astatus is None and DIG(mraw)==manifest["sha256"] and araw==raw,
                  manifest_status=200 if mstatus is None else mstatus,artifact_status=200 if astatus is None else astatus,
                  review_rows=len(view["delivery_reviews"]),artifact_sha=DIG(araw) if astatus is None else None)
            check("only manifest reference transferred, no inherited review record",view["handoff_deliveries"]==[manifest] and view["delivery_reviews"]==[])
            check("same project third party cannot retrieve predecessor",failed(lambda:third.get_file(output))[0]==404,status=404)
            reviewer.post("review",409,**c,checks=checks)
            check("late old revision review rejected",True,status=409)
            # Client download_task executes normally, driven by verified production service reads directly, not sockets.
            spec=importlib.util.spec_from_file_location("round_client_cold",ROOT/"ops/round-client.py")
            app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
            class Api:
                def call(self,route,token,body=None,response_format="json",**kwargs):
                    if token!=tokens["worker-b"]: raise AssertionError("wrong fixture credential")
                    if route.startswith("artifact?"):return successor.get_file(parse_qs(urlsplit(route).query)["path"][0])
                    return successor.get(route)
            destination=project/"successor-independent-download"
            args=SimpleNamespace(task=tid,output=destination,artifact=None,sha256=None)
            downloaded=app.download_task(SimpleNamespace(data={"token":tokens["worker-b"]}),Api(),args)
            check("actual client downloader restores prior artifact bytes", (destination/output).read_bytes()==raw,files=downloaded["verified_files"])
            admin.post("project-grant",project_id=PROJECT,name="worker-b",roles=["observer"],resources=[],version=1)
            check("executor role removal immediately revokes inherited access",failed(lambda:successor.get_file(output))[0]==404,status=404)
            admin.post("project-grant",project_id=PROJECT,name="worker-b",roles=["executor"],resources=[],version=2)
            check("explicit restored executor role restores same active handoff",successor.get_file(output)==raw)
            handoff_file=project/".state/local"/ref["path"]
            original_handoff=handoff_file.read_bytes()
            handoff_file.unlink()
            check("missing handoff source removes derived access",failed(lambda:successor.get_file(output))[0]==404,status=404)
            handoff_file.write_bytes(b"x"*len(original_handoff))
            check("tampered handoff source removes derived access",failed(lambda:successor.get_file(output))[0]==404,status=404)
            handoff_file.write_bytes(original_handoff)
            check("restored hash-bound handoff recovers specific access",successor.get_file(output)==raw)
            current=successor.get("tasks/"+tid)["task"]
            changed=control(admin,"task-scope",current,project_id=PROJECT,iteration={"goal":"new scope","previous":[],"next":[]},
                           delivery="new revision",requirements=[SKILL],review_mode="source",user_basis="",resources=[],dependencies=[])
            check("scope advances and invalidates old-scope inherited artifact read",changed["task"]["scope_version"]==current["scope_version"]+1 and failed(lambda:successor.get_file(output))[0]==404,status=404)
            worker.post("deliver-files",403,**claim_args(nextclaim),files=files); check("old holder denied writes to successor claim",True,status=403)
        finally:service.close()
    print(json.dumps({"checks":len([x for x in OBS if x.get("passed")]),"observations":OBS},ensure_ascii=False),flush=True)

if __name__=="__main__":run()
