#!/usr/bin/env python3
"""Actual rootless container + formal persistent user timer + independent recovery fixture.

No persistent production installer, no host security/linger changes, no privilege elevation
or public listener. The second container deliberately uses a different application root
to exercise the real ext4 location guard, not an identical internal mount name.
"""
import argparse,datetime,json,os,shutil,ssl,stat,subprocess,sys,tempfile,time,uuid
from http.client import HTTPSConnection
from pathlib import Path
from urllib.error import HTTPError,URLError
from urllib.parse import urlencode,urlsplit
from urllib.request import Request,urlopen

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tests/handoff"))
from verify_handoff_http import DIG,DownloadedClient
from verify_handoff_restore import certificate,free_port,fetch,restore_fixture,run_json
from verify_round import Browser,browser_admin_api,bind
from verify_upgrade import capability,register,control
from verify import check,CHECKS

PASSWORD="Disposable rootless cloud fixture! 2026"
RAW=b"rootless timer recovery synthetic output\n"
REASON="external fixture requires a revised metadata description"
TAG="rootless-timer-fixture"
PODMAN=shutil.which("podman")

def command(*args,timeout=60,expect=0,diagnostic=True):
    proc=subprocess.run([str(arg) for arg in args],capture_output=True,timeout=timeout)
    if expect is not None and proc.returncode!=expect:
        label=Path(str(args[0])).name
        # Fixture commands carry no plaintext credential arguments. Never dump stdout
        # (init-admin/identity/receipts may contain synthetic secrets).
        stderr=proc.stderr.decode("utf-8",errors="replace")[-2000:] if diagnostic else ""
        raise RuntimeError(f"{label} command failed, exit={proc.returncode}: {stderr}")
    return proc

def pod(*args,**kwargs):
    if not PODMAN or os.getuid()==0 or os.environ.get("CONTAINER_HOST"):
        raise RuntimeError("local rootless Podman unavailable; no rootful/remote fallback")
    return command(PODMAN,"--remote=false",*args,**kwargs)

def text(result):return result.stdout.decode("utf-8",errors="replace").strip()
def parsed(result):return json.loads(result.stdout)
def sha_file(path):
    import hashlib
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()

def write_private(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:stream.write(data)

def flags(mounts,network_none=False):
    result=["--userns=keep-id:uid=10001,gid=10001","--user","10001:10001",
            "--read-only","--cap-drop","all","--security-opt","no-new-privileges",
            "--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=32m","--pids-limit","96"]
    if network_none:result+=["--network","none"]
    for local,target,mode in mounts:result+=["-v",f"{local}:{target}:{mode}"]
    return result

def once(image,mounts,*args,relocated=False,expect=0):
    options=flags(mounts,network_none=True)
    if relocated:
        options+=["--workdir","/restored-app","--entrypoint","python"]
        args=("-B","-X","utf8","/restored-app/taskpool.py",*args)
    proc=pod("run","--rm","--pull=never",*options,image,*args,expect=expect,timeout=90)
    return parsed(proc) if expect==0 else proc

def start(image,name,mounts,port,relocated=False):
    app="/restored-app" if relocated else "/app"
    opts=flags(mounts)+["--name",name,"--label","relay-cloud-fixture="+os.environ["GITHUB_RUN_ID"],
                        "-p",f"127.0.0.1:{port}:{port}"]
    args=["serve","--port",str(port),"--lan-name","localhost",
          "--tls-cert",app+"/.state/tls/cert-v2.pem","--tls-key",app+"/.state/tls/key.pem"]
    if relocated:
        opts+=["--workdir",app,"--entrypoint","python"]
        args=["-B","-X","utf8",app+"/taskpool.py",*args]
    pod("run","-d","--pull=never",*opts,image,*args)
    state=text(pod("inspect","--format","{{.HostConfig.Privileged}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}}",name))
    check("actual container is nonprivileged UID10001:GID10001 and read-only root",state=="false 10001:10001 true")
    return f"https://localhost:{port}"

def stop(name):
    pod("stop","--time","30",name,timeout=45)
    state=text(pod("inspect","--format","{{.State.ExitCode}} {{.State.Running}}",name))
    check("actual container graceful exit, no active writer",state=="0 false")

def clean(name):
    exists=pod("container","exists",name,expect=None)
    if exists.returncode==0:
        state=text(pod("inspect","--format","{{.State.Running}}",name))
        if state=="true":pod("stop","--time","30",name,timeout=45,expect=None)
        pod("rm",name,expect=None)

def tls_request(url,trust,path,token=None,data=None):
    headers={"Authorization":"Bearer "+token} if token else {}
    if data is not None:
        headers["Content-Type"]="application/json";data=json.dumps(data).encode()
    try:
        with urlopen(Request(url+path,headers=headers,data=data),context=trust,timeout=15) as response:
            return response.status,response.read()
    except HTTPError as error:return error.code,error.read()

def healthy(url,trust):
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            if tls_request(url,trust,"/healthz")[0]==200:return
        except (OSError,URLError):pass
        time.sleep(0.5)
    raise RuntimeError("actual rootless TLS service did not become healthy")

class TLSClient:
    def __init__(self,url,trust,token):self.url,self.trust,self.token=url,trust,token
    def get(self,route):
        status,raw=tls_request(self.url,self.trust,"/v1/"+route,self.token)
        if status!=200:raise AssertionError(("GET",route,status))
        return json.loads(raw)
    def post(self,action,expect=200,request=None,**payload):
        status,raw=tls_request(self.url,self.trust,"/v1/"+action,self.token,
                                {"request_id":request or "rootless-"+uuid.uuid4().hex,**payload})
        if status!=expect:raise AssertionError(("POST",action,status,expect))
        return json.loads(raw)

def tls_admin(url,trust,project):
    browser=Browser(url+"/v1");parsed_url=urlsplit(url)
    browser.origin=url
    def send(path,method="GET",headers=None,data=None):
        conn=HTTPSConnection(parsed_url.hostname,parsed_url.port,context=trust,timeout=15)
        try:
            conn.request(method,path,body=data,headers=headers or {})
            response=conn.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:conn.close()
    browser.request=send
    browser.login("admin",PASSWORD);browser.send("/")
    return browser_admin_api(project,browser)

def private_backup(container,archive,tag,expected_head,output):
    # Explicit direct fallback if an existing user manager is unavailable; not timer acceptance.
    receipt=parsed(pod("exec",container,"python","-B","/app/taskpool.py","upgrade-control","backup",
                       "--archive","/backup","--tag",tag,"--timeout","30",timeout=90))
    if receipt["ok"] is not True or receipt["status"]!="backed_up" or receipt["head"]!=expected_head or receipt["manifest"]!="/backup/"+tag+".json":
        raise RuntimeError("backup receipt did not bind expected ledger")
    report=run_json(ROOT,ROOT/"ops/verify-backup.py","--archive",archive,"--tag",tag)
    if report["head"]!=expected_head or report["configuration"]!="complete" or report["service_files"]!=2:
        raise RuntimeError("strict backup verifier did not confirm complete recovery point")
    value={"head":report["head"],"tag":tag,"files":report["files"],"tls_files":report["service_files"],
           "manifest_sha256":sha_file(archive/(tag+".json")),"finished_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    write_private(output,json.dumps(value).encode())
    return value

def user_manager():
    runtime=Path("/run/user")/str(os.getuid())
    if runtime.is_dir() and runtime.stat().st_uid==os.getuid() and (runtime/"bus").is_socket() and not os.environ.get("XDG_RUNTIME_DIR"):
        os.environ["XDG_RUNTIME_DIR"]=str(runtime)
    r=command("systemctl","--user","show","--property=Version","--value",expect=None)
    return r.returncode==0 and bool(text(r))

def installer(*args,expect=0):
    return command(sys.executable,"-B",ROOT/"ops/rootless-backup.py",*args,expect=expect,timeout=90)

def timed_backup(container,archive,head,root,source,image):
    if not user_manager():
        print("FORMAL_USER_TIMER_BLOCKED","no existing user manager",flush=True)
        return private_backup(container,archive,"rootless-direct-fallback",head,root/"direct-result.json"),False
    # Test the formal installed persistent user units, not a transient test wrapper.
    calendar=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=30)).strftime("%Y-%m-%d %H:%M:%S UTC")
    unit="agent-relay-rootless-backup-"+container;timer=unit+".timer";service=unit+".service"
    config_dir=Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")
    config_path=config_dir/"agent-relay/rootless-backup"/container/"config.json"
    service_path=config_dir/"systemd/user"/service;timer_path=config_dir/"systemd/user"/timer
    # A real unrelated stopped container has no /backup. It must not be touched.
    sentinel=container+"-noarchive";unrelated=config_dir/"systemd/user"/("relay-unrelated-"+os.environ["GITHUB_RUN_ID"]+".service")
    unrelated_raw=b"[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"
    wrong=root/"other-private-archive";wrong.mkdir(mode=0o700)
    pod("create","--name",sentinel,"--network","none","--entrypoint","/bin/true",image)
    installed=False
    try:
        missing=installer("install","--container",sentinel,"--archive",archive,"--calendar",calendar,expect=None)
        check("formal installer rejects actual container lacking explicit /backup bind",
              missing.returncode!=0 and b"/backup" in missing.stderr and pod("container","exists",sentinel,expect=None).returncode==0)
        wrong_result=installer("install","--container",container,"--archive",wrong,"--calendar",calendar,expect=None)
        check("formal installer rejects wrong private archive mount before creating units",
              wrong_result.returncode!=0 and b"/backup" in wrong_result.stderr and not config_path.exists())
        unrelated.parent.mkdir(parents=True,exist_ok=True);write_private(unrelated,unrelated_raw)
        value=parsed(installer("install","--container",container,"--archive",archive,"--calendar",calendar))
        installed=True
        check("formal installation creates current user's private config and enabled persistent timer",
              value["status"]=="installed" and value["timer"]==timer and Path(value["config"])==config_path
              and stat.S_IMODE(config_path.stat().st_mode)==0o600
              and text(command("systemctl","--user","is-enabled",timer))=="enabled"
              and text(command("systemctl","--user","show",timer,"-p","Persistent","--value"))=="yes"
              and text(command("systemctl","--user","show",timer,"-p","FragmentPath","--value"))==str(timer_path))
        before=(config_path.read_bytes(),service_path.read_bytes(),timer_path.read_bytes())
        deadline=time.monotonic()+130
        while time.monotonic()<deadline:
            files=list(archive.glob("daily-*.json"))
            sw=text(command("systemctl","--user","show",service,"-p","Result","-p","ExecMainStatus","-p","ExecMainStartTimestamp","-p","ExecMainExitTimestamp","-p","SubState",expect=None))
            if len(files)==1 and "SubState=dead" in sw and "Result=success" in sw and "ExecMainStatus=0" in sw and "ExecMainExitTimestamp=" in sw:break
            if "Result=exit-code" in sw:raise RuntimeError("formal installed timer backup service failed")
            time.sleep(0.5)
        else:raise RuntimeError("formal installed timer did not produce confirmed backup within 130 seconds")
        tw=text(command("systemctl","--user","show",timer,"-p","LastTriggerUSec","-p","Result","-p","ActiveState","-p","Persistent"))
        print("FORMAL_USER_BACKUP_TIMER_EVIDENCE",tw.replace("\n","; "),sw.replace("\n","; "),flush=True)
        tag=files[0].stem;report=run_json(ROOT,ROOT/"ops/verify-backup.py","--archive",archive,"--tag",tag)
        check("actual installed persistent user timer triggers existing production backup and strict verifier",
              any(line.startswith("LastTriggerUSec=") and line.partition("=")[2].strip() not in ("","n/a","0") for line in tw.splitlines())
              and "Persistent=yes" in tw and report["head"]==head and report["service_files"]==2 and report["configuration"]=="complete")
        receipt={"head":report["head"],"tag":tag,"files":report["files"],"tls_files":report["service_files"],
                 "manifest_sha256":sha_file(files[0])}
        repeated=parsed(installer("install","--container",container,"--archive",archive,"--calendar",calendar))
        check("same formal configuration repeats idempotently without rewriting files",
              repeated["status"]=="already-configured" and before==(config_path.read_bytes(),service_path.read_bytes(),timer_path.read_bytes()))
        conflict=installer("install","--container",container,"--archive",archive,"--calendar","*-*-* 03:30:00 Asia/Hong_Kong",expect=None)
        check("different existing calendar configuration is rejected without overwriting units",
              conflict.returncode!=0 and before==(config_path.read_bytes(),service_path.read_bytes(),timer_path.read_bytes()))
        # Synthetic wrong-ID control only; restore the exact configuration before the timer unit is used.
        value=json.loads(before[0]);value["container_id"]="0"*64
        config_path.write_bytes(json.dumps(value).encode())
        try:
            wrong_id=installer("run","--config",config_path,expect=None)
            check("pinned container identity change rejects backup without new archive",
                  wrong_id.returncode!=0 and len(list(archive.glob("daily-*.json")))==1)
        finally:config_path.write_bytes(before[0])
        # Deliberately omit a synthetic certificate from the *next* snapshot only.
        # TLS process already loaded its cert; restore original bytes immediately after the negative test.
        cert=source/".state/tls/cert-v2.pem";held=cert.with_name("synthetic-cert-held")
        cert.rename(held)
        try:
            failed=command("systemctl","--user","start",service,expect=None,timeout=120)
            state=text(command("systemctl","--user","show",service,"-p","Result","-p","ExecMainStatus"))
            newfiles=[p for p in archive.glob("daily-*.json") if p.stem!=tag]
            check("actual strict verifier failure is visible as failed user service, not success",
                  failed.returncode!=0 and "Result=exit-code" in state and "ExecMainStatus=1" in state
                  and len(newfiles)==1 and json.loads(newfiles[0].read_bytes())["tls_backup"]["status"]=="incomplete"
                  and sha_file(archive/(tag+".json"))==receipt["manifest_sha256"])
            logs=text(command("journalctl","--user","--user-unit",service,"--no-pager","-n","30",expect=None))
            check("failed strict verification reports original attempt tag and no false successful receipt",
                  "Backup not confirmed" in logs and newfiles[0].stem in logs and "Backup succeeded: tag="+newfiles[0].stem not in logs)
            print("FORMAL_STRICT_VERIFIER_REJECTION",state.replace("\n","; "),"failed_tag",newfiles[0].stem,flush=True)
        finally:held.rename(cert)
        removed=parsed(installer("uninstall","--container",container))
        installed=False
        check("formal uninstall stops/removes only its own units, preserves all snapshots and unrelated container/unit",
              removed["status"]=="uninstalled" and removed["archive_retained"] is True
              and not config_path.exists() and not service_path.exists() and not timer_path.exists()
              and unrelated.read_bytes()==unrelated_raw and pod("container","exists",sentinel,expect=None).returncode==0
              and len(list(archive.glob("daily-*.json")))==2 and sha_file(archive/(tag+".json"))==receipt["manifest_sha256"])
        return receipt,True
    finally:
        if installed:
            installer("uninstall","--container",container,expect=None)
        unrelated.unlink(missing_ok=True);command("systemctl","--user","daemon-reload",expect=None)
        clean(sentinel)

def fresh_optional(root):
    # Independently exercise the ordinary fresh installer with the archive opt-in.
    suffix=os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
    name="relay-fresh-backup-"+suffix;volume=name+"-data";archive=root/"fresh-archive";archive.mkdir(mode=0o700)
    password=root/"fresh-password";write_private(password,PASSWORD.encode())
    env={**os.environ,"AR_NAME":name,"AR_VOLUME":volume,"AR_PORT":str(free_port()),
         "AR_TLS_NAME":"localhost","AR_BACKUP_DIR":str(archive),"AR_PASSWORD_FILE":str(password)}
    try:
        result=subprocess.run(["sh",str(ROOT/"ops/fresh-install.sh"),"127.0.0.1"],cwd=ROOT,env=env,capture_output=True,timeout=300)
        if result.returncode:raise RuntimeError("actual optional fresh install failed: "+result.stderr.decode("utf-8",errors="replace")[-1500:])
        check("ordinary fresh-install opt-in creates actual running rootless container with private archive",
              text(pod("inspect","--format","{{.State.Running}}",name))=="true" and archive.stat().st_uid==os.getuid())
        # Far-future fixture calendar avoids an unnecessary second backup; actual timer is tested above.
        if user_manager():
            config=parsed(installer("install","--container",name,"--archive",archive,"--calendar","2099-01-01 00:00:00 UTC"))
            check("formal backup installer accepts real named-volume fresh deployment and explicit private bind",config["status"]=="installed")
            parsed(installer("uninstall","--container",name))
        else:raise RuntimeError("fresh deployment exists but no actual user manager")
    finally:
        password.unlink(missing_ok=True);clean(name)
        pod("volume","rm",volume,expect=None)

def run():
    if not PODMAN or os.getuid()==0 or os.environ.get("CONTAINER_HOST"):raise RuntimeError("ordinary local Podman required")
    info=text(pod("info","--format","{{.Host.Security.Rootless}} {{.Host.CgroupManager}} {{.Store.GraphDriverName}}"))
    check("actual ordinary Podman engine is rootless",info.split()[:1]==["true"])
    print("ROOTLESS_ENGINE",info,flush=True)
    parent=Path(os.environ["TASKPOOL_VERIFY_TMP"])
    check("actual host fixture storage is ext4",text(command("findmnt","-T",parent,"-n","-o","FSTYPE"))=="ext4")
    suffix=os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
    image="localhost/relay-rootless-fixture:"+suffix;src_name="relay-rootless-src-"+suffix;dst_name="relay-rootless-dst-"+suffix
    # Fixed repository Containerfile and pinned base image, no privileged fallback.
    built=pod("build","--pull=missing","--network","none","-t",image,ROOT,timeout=360)
    image_id=text(pod("image","inspect","--format","{{.Id}}",image));image_sha=image_id.removeprefix("sha256:")
    check("actual rootless project container image built",len(image_sha)==64)
    print("ROOTLESS_CONTAINER_IMAGE",image_id,flush=True)
    inside=parsed(pod("run","--rm","--pull=never",*flags([],network_none=True),"--entrypoint","python",image,
                      "-B","-c","import hashlib,json,pathlib,os; print(json.dumps({'uid':os.getuid(),'hashes':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in pathlib.Path('/app/dist').glob('*.zip')}}))"))
    check("actual image UID and both fixed build package fingerprints match independent host build",
          inside["uid"]==10001 and inside["hashes"]=={name:sha_file(ROOT/"dist"/name) for name in ("task-pool-local.zip","taskpool-ai-client.zip")})
    print("ROOTLESS_IMAGE_PACKAGES",json.dumps(inside["hashes"]),flush=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="rootless-relay-") as temp:
        root=Path(temp);fresh_optional(root)
        source=root/"source";source.mkdir(mode=0o700)
        data=source/".state";data.mkdir(mode=0o700);archive=root/"archive";archive.mkdir(mode=0o700)
        mounts=[(data,"/app/.state","rw"),(archive,"/backup","rw")]
        brief=root/"brief.md";password=root/"admin-password";write_private(brief,b"synthetic deployment fixture\n");write_private(password,PASSWORD.encode())
        try:
            initialized=once(image,mounts,"init","--worker","worker-a","--worker","worker-b","--worker","worker-c","--receiver","reviewer","--authority","Synthetic rootless cloud fixture")
            check("actual rootless container passes all 33 initial ext4 checks",initialized["qualification_passed"]==33)
            once(image,mounts,"init-admin")
            old=once(image,mounts+[(brief,"/fixture-brief","ro")],"add-task","--request-id","rootless-old-task","--title","Synthetic old task",
                     "--input","/fixture-brief","--criterion","ready")["task"]["task_id"]
            once(image,mounts,"upgrade-migrate","--task",old,"--upgrade","rootless-v2","--image",image_sha)
            once(image,mounts,"round-migrate","--upgrade","rootless-v3","--image",image_sha)
            once(image,mounts,"security-migrate","--target","4","--request-id","rootless-sec4")
            security=once(image,mounts,"security-migrate","--target","5","--request-id","rootless-sec5")
            check("actual rootless store current security schema",security["security_schema"]==5)
            once(image,mounts+[(password,"/fixture-password","ro")],"admin-recover","--request-id","rootless-admin","--password-file","/fixture-password")
            password.unlink();once(image,mounts,"maintenance","off","--request-id","rootless-open")
            tokens=json.loads((data/"local/credentials.json").read_bytes())["tokens"]
            pem=certificate(source);pin=DIG(ssl.PEM_cert_to_DER_cert(pem));trust=ssl.create_default_context(cadata=pem)
            port=free_port();url=start(image,src_name,mounts,port);healthy(url,trust)
            inside=parsed(pod("exec",src_name,"python","-B","-c",
               "import json,os,pathlib,stat; from pool.storage import ext4_identity; p=pathlib.Path('/app/.state/local'); a=pathlib.Path('/backup'); print(json.dumps({'uid':os.getuid(),'gid':os.getgid(),'identity':ext4_identity(p),'archive_mode':stat.S_IMODE(a.stat().st_mode),'archive_uid':a.stat().st_uid,'uid_map':pathlib.Path('/proc/self/uid_map').read_text()}))"))
            check("actual container ext4 and private archive mapped to service UID10001 without chown/privilege",
                  inside["uid"]==inside["gid"]==inside["archive_uid"]==10001 and inside["archive_mode"]==0o700
                  and inside["identity"]["filesystem"]=="ext4" and archive.stat().st_uid==os.getuid())
            print("ROOTLESS_UID_MAPPING",inside["uid_map"].strip().replace("\n","; "),"ARCHIVE_HOST_UID",archive.stat().st_uid,flush=True)
            status,package=fetch(url,"/ai-client.zip",trust)
            check("actual source rootless TLS service publishes exact client ZIP",status==200 and DIG(package)==sha_file(ROOT/"dist/taskpool-ai-client.zip"))
            admin=tls_admin(url,trust,source);a=TLSClient(url,trust,tokens["worker-a"]);b=TLSClient(url,trust,tokens["worker-b"])
            reviewer=TLSClient(url,trust,tokens["reviewer"]);c=TLSClient(url,trust,tokens["worker-c"])
            for client,name in ((a,"worker-a"),(b,"worker-b"),(c,"worker-c")):
                bind(admin,name,"executor");capability(client,name)
            bind(admin,"reviewer","receiver")
            tid=register(admin,"reviewer",title="Synthetic actual Podman backup handoff",criteria=["ready","format"])["task_id"]
            control(admin,"task-publish",a.get("tasks/"+tid)["task"])
            producer=DownloadedClient(root/"actual-producer",url,tokens["worker-a"],package,pin)
            producer.cli("claim",tid)
            f=producer.directory/"output.md";write_private(f,RAW)
            sealed=producer.cli("deliver",tid,"--file",f,"--stop-evidence","synthetic producer stopped")["claim"]
            rev,record=next(reversed(sealed["deliveries"].items()));ref=record["manifest"];path=ref["path"].rsplit("/",1)[0]+"/output.md"
            check("external source reviewer verifies original output",fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["reviewer"])==(200,RAW))
            reviewer.post("return",claim_id=sealed["claim_id"],revision=rev,manifest_sha256=ref["sha256"],criterion="ready",criteria=["ready"],reason=REASON)
            handoff=producer.cli("handoff",tid,"--notes","sealed output and external remaining goal","--evidence","synthetic stopped")
            head=handoff["head"]
            check("source stopped task handoff not yet claimable by unrelated executor data read",
                  fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["worker-b"])[0]==404)
            receipt,timer_ok=timed_backup(src_name,archive,head,root,source,image)
            tag=receipt["tag"];manifest_file=archive/(tag+".json");manifest=json.loads(manifest_file.read_bytes())
            check("strict actual backup manifest binds source handoff and exact sealed file",
                  receipt["head"]==head and receipt["manifest_sha256"]==sha_file(manifest_file)
                  and manifest["files"][ref["path"]]["sha256"]==ref["sha256"]
                  and manifest["files"][path]["sha256"]==DIG(RAW))
            print("ROOTLESS_BACKUP_RECEIPT",json.dumps(receipt),"TIMER_CONFIRMED",timer_ok,flush=True)
            check("actual source service returns to normal after backup",parsed(pod("exec",src_name,"python","-B","/app/taskpool.py","upgrade-control","status"))["phase"]=="running")
            stop(src_name)
            original=once(image,mounts,"inspect-store")
            check("offline original source still has exact archived ledger head",original["head"]==head and original["head_sha256"]==manifest["ledger_sha256"]
                  and not any(row["task_id"]==tid for row in original["active_claims"]))
            restored=root/"restored";store=restore_fixture(restored,archive,manifest)
            # Different actual container path, exact app package from rootless image;
            # no volume marker edits or same-path qualification shortcut.
            rm=[(restored,"/restored-app","rw"),(archive,"/verified-archive","ro")]
            refused=once(image,rm,"inspect-store",relocated=True,expect=None)
            check("different actual container root refuses relocated ledger without explicit qualification",
                  refused.returncode!=0 and "ext4 数据卷或账本位置已变化" in refused.stderr.decode("utf-8",errors="replace"))
            qualified=parsed(pod("run","--rm","--pull=never",*flags(rm,network_none=True),
                      "--workdir","/restored-app","--entrypoint","python",image,"-B","/restored-app/ops/requalify-restored-store.py",
                      "--store","/restored-app/.state/local","--archive","/verified-archive","--tag",tag,"--confirm-restored-copy",timeout=90))
            check("actual relocated rootless container reruns all 33 destination probes against exact archive",
                  qualified["qualification_passed"]==33 and qualified["ledger_sha256"]==manifest["ledger_sha256"]
                  and qualified["backup_manifest_sha256"]==receipt["manifest_sha256"])
            restored_state=once(image,rm,"inspect-store",relocated=True)
            check("actual independent container restore retains original repository identity and head",
                  restored_state["repo_id"]==original["repo_id"] and restored_state["head"]==head
                  and restored_state["head_sha256"]==original["head_sha256"]
                  and (store/"repo.json").read_bytes()==(data/"local/repo.json").read_bytes())
            restore_port=free_port((port,));restored_url=start(image,dst_name,rm,restore_port,relocated=True);healthy(restored_url,trust)
            status,client_zip=fetch(restored_url,"/ai-client.zip",trust)
            check("actual restored rootless TLS listener serves exact release ZIP",status==200 and client_zip==package)
            client=DownloadedClient(root/"actual-successor",restored_url,tokens["worker-b"],client_zip,pin)
            third=DownloadedClient(root/"actual-third",restored_url,tokens["worker-c"],client_zip,pin)
            check("actual restored package authenticates successor",client.cli("whoami")["executor_id"]=="worker-b")
            check("before claim successor cannot inherit predecessor data",client.no_inherited(tid,ref,path,client.directory/"before"))
            nextclaim=client.cli("claim",tid)["claim"]["claim_id"]
            target=client.directory/"recovered";downloaded=client.cli("download",tid,"--output",target)
            view=client.cli("show",tid);goals=view["handoff_remaining"]
            check("actual ordinary release CLI restores prior bytes and exact required goal after timer snapshot",
                  nextclaim!=sealed["claim_id"] and (target/path).read_bytes()==RAW
                  and DIG((target/ref["path"]).read_bytes())==ref["sha256"]
                  and any(row["path"]==path and row["sha256"]==DIG(RAW) for row in downloaded["files"])
                  and len(goals)==1 and goals[0]["required"] is True and goals[0]["description"]==REASON
                  and goals[0]["source_revision"]==rev and goals[0]["manifest_sha256"]==ref["sha256"])
            check("actual unassigned third-party cannot get restored predecessor",
                  fetch(restored_url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["worker-c"])[0]==404
                  and third.no_inherited(tid,ref,path,third.directory/"denied"))
            stop(dst_name)
            after=once(image,rm,"inspect-store",relocated=True)
            intact=once(image,mounts,"inspect-store")
            check("restored rootless ledger advances only in new store; archive and source remain intact",
                  after["head"]>head and intact["head_sha256"]==original["head_sha256"]
                  and sha_file(manifest_file)==receipt["manifest_sha256"])
            print("ROOTLESS_DEPLOYMENT_CHECKS",len(CHECKS),"passed","TIMER_CONFIRMED",timer_ok,flush=True)
            return 0 if timer_ok else 1
        finally:
            password.unlink(missing_ok=True)
            try:clean(dst_name)
            finally:clean(src_name)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="mode",required=True)
    sub.add_parser("run")
    p=sub.add_parser("helper");p.add_argument("--container",required=True);p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--tag",required=True);p.add_argument("--head",type=int,required=True);p.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.mode=="helper":
        private_backup(args.container,args.archive,args.tag,args.head,args.output)
        return 0
    return run()

if __name__=="__main__":sys.exit(main())
