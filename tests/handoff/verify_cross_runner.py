#!/usr/bin/env python3
"""Two independent disposable CI runners: authenticated encrypted cold-state handoff.

Only synthetic fixture material, no live public service, no user/model credentials.
The transport uses GitHub artifacts and OpenSSL CMS, not Relay's online routing.
"""
import argparse,json,os,re,ssl,subprocess,sys,tarfile,tempfile,time,uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request,urlopen
from verify_handoff_http import ROOT,DIG,DownloadedClient,prepare_handoff
from verify_handoff_restore import certificate,free_port,tls_server,fetch,restore_fixture,run_json,rejected
from verify import check,CHECKS,command

PROTECTED=b"externally checked protected portion\n"
STALE=b"status=stale\n"
REVISED=b"status=ready\n"
TAG="cross-runner-handoff"
MAX_ENVELOPE=128*1024*1024

def context():
    repo,run,attempt,commit=(os.environ[key] for key in ("GITHUB_REPOSITORY","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_SHA"))
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo) or not run.isdecimal() or not attempt.isdecimal() or not re.fullmatch(r"[0-9a-f]{40}",commit):
        raise ValueError("invalid CI transaction identity")
    return {"repository":repo,"run_id":run,"attempt":attempt,"commit":commit,
            "recipient_name":f"recipient-{run}-{attempt}","sealed_name":f"sealed-{run}-{attempt}"}

def boot():
    # Distinct real boot identities, not just different process directories.
    return DIG(Path("/proc/sys/kernel/random/boot_id").read_bytes())

def tool(*args,cwd=None,expect=0):
    proc=subprocess.run([str(arg) for arg in args],cwd=cwd,capture_output=True,timeout=90)
    if proc.returncode!=expect:
        # Do not emit private tool outputs: inputs are synthetic but archive is private.
        raise RuntimeError(f"{Path(str(args[0])).name} returned {proc.returncode}, expected {expect}")
    return proc.stdout

def private_write(path,data):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as stream:stream.write(data)

def write_json(path,value):private_write(path,json.dumps(value,sort_keys=True).encode("utf-8"))
def cert_pin(path):return DIG(ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii")))
def sha_file(path):
    import hashlib
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()

def poll(kind):
    ctx=context();name=ctx[kind+"_name"]
    # Only current immutable run/attempt artifact names; no broad list/download.
    endpoint=f"repos/{ctx['repository']}/actions/runs/{ctx['run_id']}/artifacts?"+urlencode({"name":name})
    deadline=time.monotonic()+360
    while time.monotonic()<deadline:
        value=json.loads(tool("gh","api",endpoint))
        rows=[row for row in value.get("artifacts",[]) if row.get("name")==name and not row.get("expired")]
        if len(rows)>1:raise ValueError("ambiguous artifact")
        if rows:
            row=rows[0];run=row.get("workflow_run") or {}
            if (run and (str(run.get("id"))!=ctx["run_id"] or run.get("head_sha")!=ctx["commit"])) or not 0<row["size_in_bytes"]<=MAX_ENVELOPE or not isinstance(row["id"],int):
                raise ValueError("artifact binding/size mismatch")
            with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as stream:stream.write(f"artifact-id={row['id']}\n")
            print("HANDOFF_ARTIFACT_READY",name,row["id"],row.get("digest"),flush=True)
            return
        time.sleep(5)
    raise RuntimeError("same-run artifact unavailable within 360 seconds; no insecure fallback")

def recipient(root):
    ctx=context();root.mkdir(mode=0o700)
    private=root/"private";public=root/"public";private.mkdir(mode=0o700);public.mkdir(mode=0o700)
    key=private/"recipient-key.pem";cert=public/"recipient-cert.pem"
    tool("openssl","req","-x509","-newkey","rsa:3072","-nodes","-days","1",
         "-subj","/CN=relay-disposable-CI-recipient","-keyout",key,"-out",cert)
    key.chmod(0o600)
    write_json(public/"recipient.json",{"context":ctx,"certificate_sha256":cert_pin(cert),"recipient_boot_sha256":boot()})
    print("HANDOFF_RECIPIENT_BOOT_SHA256",boot(),"RECIPIENT_CERT_SHA256",cert_pin(cert),flush=True)

def cert_record(directory):
    if {p.name for p in directory.iterdir()}!={"recipient-cert.pem","recipient.json"}:
        raise ValueError("exact public recipient artifact expected")
    cert=directory/"recipient-cert.pem";value=json.loads((directory/"recipient.json").read_bytes())
    if value["context"]!=context() or value["certificate_sha256"]!=cert_pin(cert):
        raise ValueError("recipient certificate/run binding mismatch")
    return cert,value

def git(*args,cwd=None):return tool("git",*args,cwd=cwd).decode("utf-8").strip()
def external_accept(output,protected):return output==REVISED and protected==PROTECTED

def create_baseline(root,bundle,contract,old_manifest,raw):
    root.mkdir(mode=0o700)
    git("init","-b","main",cwd=root)
    git("config","user.name","Synthetic fixture",cwd=root)
    git("config","user.email","fixture@example.invalid",cwd=root)
    private_write(root/"output.md",raw);private_write(root/"protected.md",PROTECTED)
    private_write(root/"delivery-manifest.json",old_manifest);write_json(root/"handoff.json",contract)
    git("add","output.md","protected.md","delivery-manifest.json","handoff.json",cwd=root)
    git("commit","-m","Record external return and unchanged checked portion",cwd=root)
    commit=git("rev-parse","HEAD",cwd=root)
    git("bundle","create",bundle,"--all",cwd=root)
    return commit

def produce(recipient_dir,output_dir):
    ctx=context();cert,pub=cert_record(recipient_dir)
    check("producer and recipient advertise different real boot identities",boot()!=pub["recipient_boot_sha256"])
    output_dir.mkdir(mode=0o700)
    parent=Path(os.environ["TASKPOOL_VERIFY_TMP"])
    with tempfile.TemporaryDirectory(dir=parent,prefix="cross-source-") as temp:
        root=Path(temp);source=root/"source";source.mkdir(mode=0o700)
        tokens,_,tid,raw,sealed,revision,ref,path,reason=prepare_handoff(source,protected=PROTECTED)
        check("external source criteria require repair but checked portion is intact",raw==STALE and PROTECTED!=b"")
        protected_path=path.rsplit("/",1)[0]+"/protected.md"
        state=command(source,"inspect-store")
        check("source legal handoff ended; successor not claimed",not any(c["task_id"]==tid for c in state["active_claims"]))
        pem=certificate(source);tls_pin=DIG(ssl.PEM_cert_to_DER_cert(pem));trust=ssl.create_default_context(cadata=pem)
        port=free_port();archive=root/"archive"
        with tls_server(source,port) as url:
            status,old_manifest=fetch(url,"/v1/artifact?"+urlencode({"path":ref["path"]}),trust,tokens["reviewer"])
            check("external source reviewer checks exact sealed revision and protected bytes",
                  status==200 and DIG(old_manifest)==ref["sha256"]
                  and fetch(url,"/v1/artifact?"+urlencode({"path":protected_path}),trust,tokens["reviewer"])==(200,PROTECTED)
                  and fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["reviewer"])==(200,raw))
            receipt=command(source,"upgrade-control","backup","--archive",archive,"--tag",TAG,"--timeout","30")
            check("actual online source snapshot confirmed",receipt["ok"] is True and receipt["status"]=="backed_up" and receipt["head"]==state["head"])
        # tls_server performs graceful process stop and verifies return code before transfer.
        check("original synthetic service stopped and original ledger unchanged",
              command(source,"inspect-store")["head_sha256"]==state["head_sha256"])
        report=run_json(source,source/"ops/verify-backup.py","--archive",archive,"--tag",TAG)
        manifest_file=archive/(TAG+".json");manifest=json.loads(manifest_file.read_bytes())
        check("source strict snapshot verification covers both artifacts and TLS identity",
              report["head"]==state["head"] and report["configuration"]=="complete" and report["service_files"]==2
              and manifest["files"][path]["sha256"]==DIG(raw)
              and manifest["files"][protected_path]["sha256"]==DIG(PROTECTED))
        contract={"task":tid,"claim":sealed["claim"]["claim_id"],"revision":revision,"manifest":ref,
                  "output_sha256":DIG(raw),"protected_sha256":DIG(PROTECTED),
                  "required_criterion":"ready","required_reason":reason,
                  "external_protected_check":"passed-by-fixture-reviewer"}
        bundle=root/"baseline.bundle"
        baseline_commit=create_baseline(root/"baseline-repo",bundle,contract,old_manifest,raw)
        witness={"context":ctx,"recipient_boot_sha256":pub["recipient_boot_sha256"],"recipient_certificate_sha256":pub["certificate_sha256"],
                 "producer_boot_sha256":boot(),"producer_store":str(source/".state/local"),"source_tls_port":port,"source_tls_sha256":tls_pin,
                 "source_head":state["head"],"source_ledger_sha256":state["head_sha256"],"source_repo_id":state["repo_id"],
                 "backup_manifest_sha256":sha_file(manifest_file),"backup_count":report["files"],
                 "service_bundle_sha256":sha_file(ROOT/"dist/task-pool-local.zip"),
                 "client_bundle_sha256":sha_file(ROOT/"dist/taskpool-ai-client.zip"),
                 "baseline_commit":baseline_commit,"baseline_bundle_sha256":sha_file(bundle),"contract":contract,
                 "path":path,"protected_path":protected_path,
                 # These fixture-only credentials remain inside the encrypted envelope.
                 "tokens":{name:tokens[name] for name in ("worker-b","worker-c","reviewer")},
                 "producer_credential_sha256":DIG(tokens["worker-a"].encode())}
        write_json(root/"witness.json",witness)
        clear=root/"private-transfer.tar.gz"
        with tarfile.open(clear,"w:gz",compresslevel=6) as tar:
            for name in ("archive","baseline.bundle","witness.json"):tar.add(root/name,arcname=name)
        if clear.stat().st_size>MAX_ENVELOPE//2:raise ValueError("fixture archive too large")
        sealed_file=output_dir/"sealed.cms"
        # RSA-OAEP key transport, AES-256-GCM authenticated CMS envelope. Only ciphertext leaves this runner.
        tool("openssl","cms","-encrypt","-aes-256-gcm","-binary","-outform","DER","-in",clear,
             "-out",sealed_file,"-recip",cert,"-keyopt","rsa_padding_mode:oaep")
        public={"context":ctx,"recipient_certificate_sha256":pub["certificate_sha256"],"recipient_boot_sha256":pub["recipient_boot_sha256"],
                "producer_boot_sha256":boot(),"backup_manifest_sha256":witness["backup_manifest_sha256"],
                "ciphertext_sha256":sha_file(sealed_file),"baseline_bundle_sha256":witness["baseline_bundle_sha256"]}
        write_json(output_dir/"sealed-proof.json",public)
        print("HANDOFF_SOURCE_BOOT_SHA256",boot(),"SOURCE_STORE_PATH_SHA256",DIG(witness["producer_store"].encode()),flush=True)
        print("HANDOFF_SOURCE_LEDGER",state["head"],state["head_sha256"],"SNAPSHOT_FILES",report["files"],report["service_files"],flush=True)
        print("HANDOFF_CIPHERTEXT_SHA256",public["ciphertext_sha256"],"BACKUP_MANIFEST_SHA256",public["backup_manifest_sha256"],flush=True)
    # Private clear archive/source are gone before workflow uploads the allowlisted two files.
    check("only ciphertext and public nonsecret proof are exported",set(p.name for p in output_dir.iterdir())=={"sealed.cms","sealed-proof.json"})
    print("CROSS_RUNNER_PRODUCER",len(CHECKS),"checks passed",flush=True)

def baseline_receive(root,bundle,w):
    check("Git baseline bundle transferred exactly",sha_file(bundle)==w["baseline_bundle_sha256"])
    clone=root/"baseline-independent"
    git("clone",bundle,clone)
    git("bundle","verify",bundle,cwd=clone)
    git("fsck","--full",cwd=clone)
    old=git("rev-parse","HEAD",cwd=clone)
    contract=json.loads((clone/"handoff.json").read_bytes())
    check("ordinary Git clone recovers same explicit return contract and exact old manifest",
          old==w["baseline_commit"] and contract==w["contract"]
          and DIG((clone/"delivery-manifest.json").read_bytes())==contract["manifest"]["sha256"]
          and DIG((clone/"output.md").read_bytes())==contract["output_sha256"]
          and DIG((clone/"protected.md").read_bytes())==contract["protected_sha256"])
    (clone/"output.md").write_bytes((clone/"output.md").read_bytes().replace(b"stale",b"ready"))
    git("config","user.name","Synthetic successor",cwd=clone);git("config","user.email","fixture@example.invalid",cwd=clone)
    git("add","output.md",cwd=clone);git("commit","-m","Apply explicit return only",cwd=clone)
    check("Git baseline independently preserves checked portion and passes external fixture contract",
          git("diff","--name-only",old,"HEAD",cwd=clone)=="output.md"
          and external_accept((clone/"output.md").read_bytes(),(clone/"protected.md").read_bytes()))
    print("CROSS_RUNNER_GIT_BASELINE_PASS",git("rev-parse","HEAD",cwd=clone),flush=True)

def post_review(url,trust,token,body):
    data=json.dumps({"request_id":"cross-review-"+uuid.uuid4().hex,**body}).encode()
    request=Request(url+"/v1/review",data=data,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    try:
        with urlopen(request,context=trust,timeout=15) as response:return response.status
    except HTTPError as error:return error.code

def consume(recipient_root,sealed_dir):
    cert,pub=cert_record(recipient_root/"public");ctx=context()
    key=recipient_root/"private/recipient-key.pem"
    if key.stat().st_mode&0o077:raise ValueError("recipient key is not private")
    if {p.name for p in sealed_dir.iterdir()}!={"sealed.cms","sealed-proof.json"}:raise ValueError("unexpected sealed artifact contents")
    sealed=sealed_dir/"sealed.cms";public=json.loads((sealed_dir/"sealed-proof.json").read_bytes())
    check("sealed artifact is bound to current run, this receiver certificate and exact ciphertext",
          public["context"]==ctx and public["recipient_certificate_sha256"]==cert_pin(cert)
          and public["recipient_boot_sha256"]==boot()==pub["recipient_boot_sha256"]
          and public["producer_boot_sha256"]!=boot()
          and sealed.stat().st_size<=MAX_ENVELOPE and sha_file(sealed)==public["ciphertext_sha256"])
    parent=Path(os.environ["TASKPOOL_VERIFY_TMP"])
    with tempfile.TemporaryDirectory(dir=parent,prefix="cross-consumer-") as temp:
        root=Path(temp)
        damaged=bytearray(sealed.read_bytes());damaged[-1]^=1;bad=root/"damaged.cms";private_write(bad,damaged)
        failure=subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-in",str(bad),"-recip",str(cert),
                                "-inkey",str(key),"-out",str(root/"discard")],capture_output=True,timeout=30)
        check("tampered ciphertext fails authentication; no extraction/use of partial plaintext",failure.returncode!=0)
        (root/"discard").unlink(missing_ok=True);bad.unlink()
        plaintext=root/"private-transfer.tar.gz"
        tool("openssl","cms","-decrypt","-binary","-inform","DER","-in",sealed,"-recip",cert,"-inkey",key,"-out",plaintext)
        extracted=root/"received";extracted.mkdir(mode=0o700)
        with tarfile.open(plaintext,"r:gz") as tar:tar.extractall(extracted,filter="data")
        plaintext.unlink()
        w=json.loads((extracted/"witness.json").read_bytes())
        check("decrypted producer witness and recipient match public proof and exact run commit",
              w["context"]==ctx and w["recipient_certificate_sha256"]==public["recipient_certificate_sha256"]
              and w["producer_boot_sha256"]==public["producer_boot_sha256"]!=boot()
              and w["recipient_boot_sha256"]==boot()
              and w["backup_manifest_sha256"]==public["backup_manifest_sha256"]
              and w["baseline_bundle_sha256"]==public["baseline_bundle_sha256"]
              and not Path(w["producer_store"]).exists()
              and w["service_bundle_sha256"]==sha_file(ROOT/"dist/task-pool-local.zip")
              and w["client_bundle_sha256"]==sha_file(ROOT/"dist/taskpool-ai-client.zip"))
        print("HANDOFF_CONSUMER_BOOT_SHA256",boot(),"SOURCE_BOOT_SHA256",w["producer_boot_sha256"],flush=True)
        print("HANDOFF_CIPHERTEXT_SHA256",sha_file(sealed),"BACKUP_MANIFEST_SHA256",w["backup_manifest_sha256"],flush=True)
        baseline_receive(root,extracted/"baseline.bundle",w)
        archive=extracted/"archive";manifest_file=archive/(TAG+".json")
        report=run_json(ROOT,ROOT/"ops/verify-backup.py","--archive",archive,"--tag",TAG)
        manifest=json.loads(manifest_file.read_bytes())
        check("independent runner verifies received archive manifest and full saved ledger",
              sha_file(manifest_file)==w["backup_manifest_sha256"]
              and report["head"]==w["source_head"] and report["files"]==w["backup_count"]
              and report["service_files"]==2 and manifest["ledger_sha256"]==w["source_ledger_sha256"])
        restored=root/"restored";store=restore_fixture(restored,archive,manifest)
        check("separate cloud runner cannot start raw moved copy without explicit qualification",
              rejected(restored,restored/"taskpool.py","inspect-store",needle="ext4 数据卷或账本位置已变化"))
        qualified=run_json(restored,restored/"ops/requalify-restored-store.py","--store",store,"--archive",archive,
                           "--tag",TAG,"--confirm-restored-copy")
        check("actual second runner completes all 33 destination qualification probes",
              qualified["qualification_passed"]==33 and qualified["ledger_sha256"]==w["source_ledger_sha256"]
              and qualified["backup_manifest_sha256"]==w["backup_manifest_sha256"])
        state=command(restored,"inspect-store")
        check("restored second runner opens original ledger state and different local path",
              state["head"]==w["source_head"] and state["head_sha256"]==w["source_ledger_sha256"]
              and state["repo_id"]==w["source_repo_id"] and str(store)!=w["producer_store"]
              and not any(row["task_id"]==w["contract"]["task"] for row in state["active_claims"]))
        print("HANDOFF_RESTORED_STORE_PATH_SHA256",DIG(str(store).encode()),flush=True)
        pem=(restored/".state/tls/cert-v2.pem").read_text(encoding="ascii")
        check("restored certificate pin exactly matches independent source pin",DIG(ssl.PEM_cert_to_DER_cert(pem))==w["source_tls_sha256"])
        trust=ssl.create_default_context(cadata=pem);tokens=w["tokens"];port=free_port((w["source_tls_port"],))
        check("different actual executor credentials in two runners",DIG(tokens["worker-b"].encode())!=w["producer_credential_sha256"])
        contract=w["contract"];tid=contract["task"];ref=contract["manifest"];path=w["path"];protected_path=w["protected_path"]
        with tls_server(restored,port) as url:
            status,bundle=fetch(url,"/ai-client.zip",trust)
            check("restored second-runner actual ZIP equals independent clean build",status==200 and DIG(bundle)==w["client_bundle_sha256"])
            client=DownloadedClient(root/"fresh-successor",url,tokens["worker-b"],bundle,w["source_tls_sha256"])
            third=DownloadedClient(root/"fresh-third",url,tokens["worker-c"],bundle,w["source_tls_sha256"])
            check("actual published successor authenticates independently over local TLS",client.cli("whoami")["executor_id"]=="worker-b")
            check("successor before claim cannot obtain source bytes or target goals",client.no_inherited(tid,ref,path,client.directory/"before"))
            claim=client.cli("claim",tid)["claim"];target=client.directory/"recovered"
            check("ordinary current claim and empty download target",claim["claim_id"]!=contract["claim"] and not target.exists())
            downloaded=client.cli("download",tid,"--output",target)
            got={row["path"]:row["sha256"] for row in downloaded["files"]}
            old_manifest=(target/ref["path"]).read_bytes();raw=(target/path).read_bytes();protected=(target/protected_path).read_bytes()
            check("cross-runner ordinary download infers old manifest and both actual old artifacts",
                  got[ref["path"]]==DIG(old_manifest)==ref["sha256"] and got[path]==DIG(raw)==contract["output_sha256"]
                  and got[protected_path]==DIG(protected)==contract["protected_sha256"] and raw==STALE and protected==PROTECTED)
            view=client.cli("show",tid);goals=view["handoff_remaining"]
            check("cross-runner ordinary show gives exact unresolved goal and no prior private review",
                  len(goals)==1 and goals[0]["required"] is True and goals[0]["criterion"]==contract["required_criterion"]
                  and goals[0]["description"]==contract["required_reason"] and goals[0]["source_revision"]==contract["revision"]
                  and goals[0]["source_claim_id"]==contract["claim"] and goals[0]["manifest_sha256"]==ref["sha256"]
                  and not view["delivery_reviews"])
            check("unassigned third party in restored runner denied old data/goals",
                  fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["worker-c"])[0]==404
                  and fetch(url,"/v1/artifact?"+urlencode({"path":protected_path}),trust,tokens["worker-c"])[0]==404
                  and third.no_inherited(tid,ref,path,third.directory/"denied"))
            # Deterministic fixture successor repairs the required field while preserving checked bytes.
            work=client.directory/"repair";work.mkdir(mode=0o700)
            out=work/"output.md";keep=work/"protected.md"
            private_write(out,raw.replace(b"stale",b"ready"));private_write(keep,protected)
            repaired=client.cli("deliver",tid,"--file",out,"--file",keep,"--stop-evidence","synthetic successor stopped")["claim"]
            revision,record=next(reversed(repaired["deliveries"].items()));newref=record["manifest"]
            check("Relay did not auto accept the repaired revision",repaired["W"]["state"]=="review")
            prefix=newref["path"].rsplit("/",1)[0]
            rs,new_manifest=fetch(url,"/v1/artifact?"+urlencode({"path":newref["path"]}),trust,tokens["reviewer"])
            oscode,external_out=fetch(url,"/v1/artifact?"+urlencode({"path":prefix+"/output.md"}),trust,tokens["reviewer"])
            pscode,external_keep=fetch(url,"/v1/artifact?"+urlencode({"path":prefix+"/protected.md"}),trust,tokens["reviewer"])
            check("external fixture evaluator independently accepts repair and unchanged protected bytes",
                  rs==oscode==pscode==200 and DIG(new_manifest)==newref["sha256"]
                  and DIG(external_keep)==contract["protected_sha256"] and external_accept(external_out,external_keep))
            review={"claim_id":repaired["claim_id"],"revision":revision,"manifest_sha256":newref["sha256"],
                    "checks":[{"id":"ready","path":prefix+"/output.md","sha256":DIG(external_out),"note":"external fixture contract satisfied"},
                              {"id":"format","path":prefix+"/protected.md","sha256":DIG(external_keep),"note":"external fixture protected bytes unchanged"}]}
            check("successor cannot independently accept its own repair",post_review(url,trust,tokens["worker-b"],review)==403)
            check("external receiver explicitly accepts actual repaired revision",post_review(url,trust,tokens["reviewer"],review)==200)
            final=client.cli("show",tid)["delivery_reviews"]
            check("ledger binds external acceptance to new manifest and no original review leakage",
                  len(final)==1 and final[0]["manifest_sha256"]==newref["sha256"]
                  and final[0]["review"]["verdict"]=="accept" and final[0]["reviewer"]=="reviewer")
            print("CROSS_RUNNER_OLD_MANIFEST_SHA256",DIG(old_manifest),"NEW_MANIFEST_SHA256",DIG(new_manifest),flush=True)
            print("CROSS_RUNNER_PROTECTED_SHA256",DIG(external_keep),"REPAIRED_SHA256",DIG(external_out),flush=True)
        after=command(restored,"inspect-store")
        check("only restored ledger advanced while original archive remained immutable",
              after["head"]>w["source_head"] and sha_file(manifest_file)==w["backup_manifest_sha256"])
    print("CROSS_RUNNER_CONSUMER",len(CHECKS),"checks passed",flush=True)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="mode",required=True)
    p=sub.add_parser("poll");p.add_argument("kind",choices=("recipient","sealed"))
    p=sub.add_parser("recipient");p.add_argument("root",type=Path)
    p=sub.add_parser("produce");p.add_argument("recipient",type=Path);p.add_argument("sealed",type=Path)
    p=sub.add_parser("consume");p.add_argument("recipient",type=Path);p.add_argument("sealed",type=Path)
    args=parser.parse_args()
    if args.mode=="poll":poll(args.kind)
    elif args.mode=="recipient":recipient(args.root)
    elif args.mode=="produce":produce(args.recipient,args.sealed)
    else:consume(args.recipient,args.sealed)

if __name__=="__main__":main()
