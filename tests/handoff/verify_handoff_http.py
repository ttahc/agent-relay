#!/usr/bin/env python3
"""Actual loopback HTTP smoke for same-scope authorized handoff retrieval and remaining goals."""
import base64,json,os,subprocess,sys,tempfile,zipfile
from io import BytesIO
from pathlib import Path
from urllib.parse import urlencode
from verify_cold_service import ROOT,DIG,setup
from verify_round import Browser,Client,browser_admin_api,bind
from verify_upgrade import capability,register,control,PROJECT,SKILL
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

class DownloadedClient:
    """Separate fresh client workspace, bootstrapped with an existing fixture account only."""
    def __init__(self, directory, url, token, archive, certificate_sha256=None):
        self.directory=directory
        self.directory.mkdir(mode=0o700)
        assert not any(self.directory.iterdir())
        with zipfile.ZipFile(BytesIO(archive)) as z:
            z.extractall(self.directory)
        self.credential=self.directory/"credential.json"
        fd=os.open(self.credential,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            json.dump({"url":url.removesuffix("/v1"),"token":token,
                       "certificate_sha256":certificate_sha256},stream)
        self.loopback_flags=["--allow-loopback"] if url.startswith("http:") else []
        self.script=self.directory/"ops/round-client.py"

    def cli(self,*args,expect=0):
        env={key:value for key,value in os.environ.items() if key not in ("PYTHONPATH","PYTHONHOME")}
        result=subprocess.run([sys.executable,"-I","-B","-X","utf8",str(self.script),
            "--state",str(self.credential),*self.loopback_flags,*map(str,args)],cwd=self.directory,
            env=env,capture_output=True,text=True,encoding="utf-8",timeout=45)
        if expect is not None and result.returncode!=expect:
            raise AssertionError((args[0],result.returncode,result.stderr[-800:]))
        if result.returncode:
            return None
        return json.loads(result.stdout)

    def no_inherited(self,tid,ref,path,target):
        view=self.cli("show",tid)
        # If ordinary download encounters another valid but inaccessible reference it may
        # fail; it must never leave the unauthorized predecessor manifest/output on disk.
        downloaded=self.cli("download",tid,"--output",target,expect=None)
        return (view["handoff_deliveries"]==[] and view["handoff_remaining"]==[]
                and not (target/ref["path"]).exists() and not (target/path).exists()
                and (downloaded is None or all(row["path"] not in (ref["path"],path)
                                               for row in downloaded["files"])))

def prepare_handoff(project, protected=None):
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
        if protected is None:
            first=claim(a,tid);raw=b"synthetic independent HTTP artifact\n"
            sealed=a.post("deliver-files",**claim_args(first),files=[{"name":"output.md","content":base64.b64encode(raw).decode()}],
                          stop_evidence="synthetic producer actually stopped")
        else:
            # Cross-runner producer uses the same ordinary published CLI that the successor will use.
            status,bundle=call(url.removesuffix("/v1")+"/ai-client.zip",raw=True)
            check("source producer served package equals clean build",status==200
                  and bundle==(ROOT/"dist/taskpool-ai-client.zip").read_bytes())
            producer=DownloadedClient(project/"fresh-producer",url,tokens["worker-a"],bundle)
            check("source ordinary producer authenticates independently",producer.cli("whoami")["executor_id"]=="worker-a")
            first=producer.cli("claim",tid);raw=b"status=stale\n"
            output=producer.directory/"output.md";output.write_bytes(raw)
            keep=producer.directory/"protected.md";keep.write_bytes(protected)
            sealed=producer.cli("deliver",tid,"--file",output,"--file",keep,
                                "--stop-evidence","synthetic producer actually stopped")
        rev,record=next(reversed(sealed["claim"]["deliveries"].items()))
        ref=record["manifest"];path=ref["path"].rsplit("/",1)[0]+"/output.md"
        check("authorized HTTP reviewer reads exact output",artifact(url,tokens["reviewer"],path)==(200,raw))
        if protected is not None:
            keep_path=path.rsplit("/",1)[0]+"/protected.md"
            check("external source checker verifies protected portion",artifact(url,tokens["reviewer"],keep_path)==(200,protected))
        reason="replace stale metadata field"
        reviewer.post("return",claim_id=sealed["claim"]["claim_id"],revision=rev,manifest_sha256=ref["sha256"],
                      criterion="ready",criteria=["ready"],reason=reason)
        if protected is None:
            a.post("handoff",**claim_args({"claim":a.get("tasks/"+tid)["claims"][-1]}),
                   notes="Prior files sealed; see recorded required work.",stop_evidence="synthetic stopped")
        else:
            producer.cli("handoff",tid,"--notes","Prior files sealed; see recorded required work.",
                         "--evidence","synthetic stopped")
        check("unassigned HTTP successor denied inherited file",artifact(url,tokens["worker-b"],path)[0]==404)
    return tokens,password,tid,raw,sealed,rev,ref,path,reason

def run():
    parent=Path(os.environ.get("TASKPOOL_VERIFY_TMP",ROOT/".state"));parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="http-handoff-") as temp:
        project=Path(temp)
        tokens,password,tid,raw,sealed,rev,ref,path,reason=prepare_handoff(project)
        # Restart actual process without carrying prior client memory.
        with server(project) as (_,url):
            admin,a,b,c,reviewer=auth(project,url,tokens,password)
            # Independently compare server-served package against the clean build produced by CI.
            # It is not sufficient to import the source client or use a direct service adapter.
            status,archive=call(url.removesuffix("/v1")+"/ai-client.zip",raw=True)
            built=(ROOT/"dist/taskpool-ai-client.zip").read_bytes()
            check("served client ZIP byte-identical to independent clean build",status==200 and archive==built)
            print("SERVED_CLIENT_ZIP_SHA256",DIG(archive),flush=True)
            # A new directory and only the already-authenticated fixture account credentials;
            # invitation/enrollment is independently tested by the original verification suites.
            successor=DownloadedClient(project/"client-b-pristine",url,tokens["worker-b"],archive)
            third=DownloadedClient(project/"client-c-pristine",url,tokens["worker-c"],archive)
            check("downloaded CLI authenticates successor",successor.cli("whoami")["executor_id"]=="worker-b")
            check("downloaded CLI before claim has no predecessor access",
                  successor.no_inherited(tid,ref,path,successor.directory/"before"))
            receipt=successor.cli("claim",tid)
            view=b.get("tasks/"+tid)
            check("downloaded CLI real claim belongs to new worker",
                  receipt["claim"]["claim_id"]==view["claims"][-1]["claim_id"]
                  and receipt["claim"]["claim_id"]!=sealed["claim"]["claim_id"])
            target=successor.directory/"recovered"
            check("successor download destination never pre-populated",not target.exists())
            # Supply only task ID and local output directory, never prior artifact path or hash.
            downloaded=successor.cli("download",tid,"--output",target)
            cli_view=successor.cli("show",tid)
            found={row["path"]:row for row in downloaded["files"]}
            retrieved=(target/path).read_bytes()
            manifest=(target/ref["path"]).read_bytes()
            listed=next(item for item in json.loads(manifest)["outputs"] if item["path"]=="output.md")
            check("served ZIP CLI inferred old manifest and output without path or digest arguments",
                  {ref["path"],path}<=found.keys() and found[ref["path"]]["sha256"]==ref["sha256"]
                  and found[path]["sha256"]==DIG(raw))
            check("served ZIP CLI independently verifies recovered original bytes",
                  retrieved==raw and DIG(retrieved)==listed["sha256"] and DIG(manifest)==ref["sha256"]
                  and cli_view["handoff_deliveries"]==[ref])
            goals=cli_view["handoff_remaining"]
            check("served ZIP CLI show binds exact required remaining work to sealed revision",
                  len(goals)==1 and goals[0]["required"] is True and goals[0]["criterion"]=="ready"
                  and goals[0]["description"]==reason and goals[0]["manifest_sha256"]==DIG(manifest)
                  and goals[0]["source_revision"]==rev and goals[0]["source_claim_id"]==sealed["claim"]["claim_id"]
                  and not cli_view["delivery_reviews"])
            check("downloaded third-party CLI cannot infer or retrieve inherited output",
                  third.no_inherited(tid,ref,path,third.directory/"denied"))
            print("CLI_RECOVERED_MANIFEST_SHA256",DIG(manifest),flush=True)
            print("CLI_RECOVERED_ARTIFACT_SHA256",DIG(retrieved),flush=True)
            status,mraw=artifact(url,tokens["worker-b"],ref["path"])
            check("HTTP successor reads exact previous manifest",status==200 and DIG(mraw)==ref["sha256"] and view["handoff_deliveries"]==[ref])
            check("HTTP successor recovers exact old bytes",artifact(url,tokens["worker-b"],path)==(200,raw))
            rows=view["handoff_remaining"]
            check("HTTP task detail provides required return goal",len(rows)==1 and rows[0]["criterion"]=="ready" and rows[0]["description"]==reason and rows[0]["manifest_sha256"]==ref["sha256"] and not view["delivery_reviews"])
            check("HTTP same-project third worker denied file and inherited goals",artifact(url,tokens["worker-c"],path)[0]==404 and c.get("tasks/"+tid)["handoff_remaining"]==[])
            print("HTTP_ARTIFACT_SHA256",DIG(raw),flush=True)
            admin.post("project-grant",project_id=PROJECT,name="worker-b",roles=["observer"],resources=[],version=1)
            check("HTTP role revoke removes inherited access and goals",artifact(url,tokens["worker-b"],path)[0]==404 and b.get("tasks/"+tid)["handoff_remaining"]==[])
            check("downloaded CLI role revoke denies fresh predecessor download and goals",
                  successor.no_inherited(tid,ref,path,successor.directory/"revoked"))
            admin.post("project-grant",project_id=PROJECT,name="worker-b",roles=["executor"],resources=[],version=2)
            check("explicit executor grant restores inherited records before scope change",
                  successor.cli("show",tid)["handoff_deliveries"]==[ref])
            old=b.get("tasks/"+tid)["task"]
            requirement=" | ".join([SKILL["id"],SKILL["kind"],SKILL["value"],"必需",SKILL["evidence"]])
            control(admin,"task-scope",old,project_id=PROJECT,iteration_goal="new scope",
                    iteration_previous="",iteration_next="",delivery="new revision",requirements=requirement,
                    review_mode="source",user_basis="",resources=[],dependencies=[])
            advanced=successor.cli("show",tid)["task"]
            check("scope version advanced by one through real browser route",advanced["scope_version"]==old["scope_version"]+1)
            check("downloaded CLI old-scope access and required goals not inherited",
                  artifact(url,tokens["worker-b"],path)[0]==404
                  and successor.no_inherited(tid,ref,path,successor.directory/"old-scope"))
    print("HTTP_HANDOFF_SMOKE",len(CHECKS),"checks passed",flush=True)

if __name__=="__main__":run()
