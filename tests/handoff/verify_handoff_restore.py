#!/usr/bin/env python3
"""Live consistency snapshot and independent private restore of a stopped-worker handoff.

Manual fixture restore only: no new product restore command, no live overwrite,
no transfer of a production archive, no systemd or Podman changes.
"""
import json,os,socket,sqlite3,ssl,subprocess,sys,tempfile,zipfile
from contextlib import closing,contextmanager
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from urllib.parse import urlencode
from verify_handoff_http import ROOT,DIG,DownloadedClient,prepare_handoff
from verify import command,check,CHECKS
from pool.backup import service_restore_targets
from pool.storage import RESTORE_ADMISSION
from 协作存储 import digest,encoded

def run_json(project,*argv):
    result=subprocess.run([sys.executable,"-B","-X","utf8",*map(str,argv)],
                          cwd=project,capture_output=True,timeout=60)
    if result.returncode:
        raise RuntimeError(("fixture command failed",result.returncode,result.stderr.decode("utf-8",errors="replace")[-800:]))
    return json.loads(result.stdout)

def rejected(project,*argv,needle):
    proc=subprocess.run([sys.executable,"-B","-X","utf8",*map(str,argv)],cwd=project,
                         capture_output=True,timeout=60)
    return proc.returncode!=0 and needle in proc.stderr.decode("utf-8",errors="replace")

def certificate(project):
    directory=project/".state/tls"
    directory.mkdir(mode=0o700)
    key,cert=directory/"key.pem",directory/"cert-v2.pem"
    result=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
        "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-addext","basicConstraints=critical,CA:TRUE","-keyout",str(key),"-out",str(cert)],
        capture_output=True,timeout=30)
    if result.returncode:raise RuntimeError("fixture certificate generation failed")
    key.chmod(0o600);cert.chmod(0o600)
    return cert.read_text(encoding="ascii")

def free_port(excluded=()):
    # Existing TLS service requires a fixed port and binds its normal LAN listener.
    # Only local HTTPS requests are made on this disposable hosted runner.
    for _ in range(10):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
            if port not in excluded:return port
    raise RuntimeError("could not choose a distinct ephemeral port")

@contextmanager
def tls_server(project,port):
    tls=project/".state/tls"
    argv=[sys.executable,"-B","-X","utf8",str(project/"taskpool.py"),"serve","--port",str(port),
          "--lan-name","localhost","--tls-key",str(tls/"key.pem"),"--tls-cert",str(tls/"cert-v2.pem")]
    proc=subprocess.Popen(argv,cwd=project,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        lines=[]
        for line in iter(proc.stdout.readline,b""):
            lines.append(line)
            if line.rstrip()==b"}":break
        if not lines:raise RuntimeError("TLS service failed: "+proc.stderr.read().decode("utf-8",errors="replace")[-800:])
        start=json.loads(b"".join(lines))
        if start["url"]!=f"https://localhost:{port}":raise AssertionError("unexpected TLS listener")
        if Path(start["store"]).resolve()!= (project/".state/local").resolve():raise AssertionError("unexpected store")
        yield start["url"]
    finally:
        if proc.poll() is None:proc.terminate()
        try:proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill();proc.communicate();raise RuntimeError("synthetic TLS service did not stop gracefully")
        if proc.returncode!=0:raise RuntimeError("synthetic TLS service did not stop normally")

def fetch(base,route,context,token=None):
    headers={"Authorization":"Bearer "+token} if token else {}
    try:
        with urlopen(Request(base+route,headers=headers),context=context,timeout=15) as response:
            return response.status,response.read()
    except HTTPError as error:return error.code,error.read()

def restore_fixture(project,archive,manifest):
    """Copy only independently verified manifest objects to a never-existing store."""
    assert not project.exists()
    project.mkdir(mode=0o700)
    with zipfile.ZipFile(ROOT/"dist/task-pool-local.zip") as z:z.extractall(project)
    store=project/".state/local"
    store.mkdir(parents=True,mode=0o700)
    tls=store.parent/"tls";tls.mkdir(mode=0o700)
    targets={name:store/name for name in manifest["files"]}
    service_targets=service_restore_targets(store,manifest["service_files"])
    for listing,mapping in ((manifest["files"],targets),(manifest["service_files"],service_targets)):
        for name,row in listing.items():
            target=mapping[name]
            if not target.resolve().is_relative_to(store.parent.resolve()):raise AssertionError("restore target escaped")
            target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            obj=archive/"objects"/row["sha256"]
            data=obj.read_bytes()
            if len(data)!=row["bytes"] or DIG(data)!=row["sha256"]:raise AssertionError("archive changed since verifier")
            fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            # No permission broadening, hard links, symlinks or copy of source store.
            if target.read_bytes()!=data or target.is_symlink():raise AssertionError("restore readback mismatch")
    with closing(sqlite3.connect((store/"http-journal.sqlite3").as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        check("restored SQLite journal integrity_check succeeds",db.execute("PRAGMA integrity_check").fetchone()==("ok",))
    return store

def run():
    parent=Path(os.environ.get("TASKPOOL_VERIFY_TMP",ROOT/".state"));parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent,prefix="handoff-backup-") as temp:
        root=Path(temp);source=root/"source";source.mkdir(mode=0o700)
        tokens,_,tid,raw,sealed,revision,ref,path,reason=prepare_handoff(source)
        original=source/".state/local";archive=root/"archive";tag="handoff-before-successor"
        state=command(source,"inspect-store")
        check("backup boundary: handoff completed and no successor claim active",
              not any(row["task_id"]==tid for row in state["active_claims"]))
        pem=certificate(source);pin=DIG(ssl.PEM_cert_to_DER_cert(pem))
        trust=ssl.create_default_context(cadata=pem)
        source_port=free_port()
        # Normal backup entry point on the actual sole active HTTPS service.
        with tls_server(source,source_port) as url:
            check("source actual TLS predecessor retained and successor denied",
                  fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["reviewer"])==(200,raw)
                  and fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["worker-b"])[0]==404)
            receipt=command(source,"upgrade-control","backup","--archive",archive,"--tag",tag,"--timeout","30")
            check("live consistent backup receipt confirmed",receipt["ok"] is True and receipt["status"]=="backed_up"
                  and receipt["manifest"]==str(archive/(tag+".json")) and receipt["head"]==state["head"])
            check("source service resumed normal operation after backup",
                  command(source,"upgrade-control","status")["phase"]=="running")
        report=run_json(source,source/"ops/verify-backup.py","--archive",archive,"--tag",tag)
        manifest_path=archive/(tag+".json");manifest= json.loads(manifest_path.read_bytes())
        check("official verifier confirms complete TLS and configuration snapshot",
              report["head"]==state["head"] and report["configuration"]=="complete"
              and report["files"]==len(manifest["files"]) and report["service_files"]==2)
        check("snapshot exact ledger head and sealed output fingerprint",
              manifest["ledger_sha256"]==state["head_sha256"]
              and manifest["files"][ref["path"]]["sha256"]==ref["sha256"]
              and manifest["files"][path]["sha256"]==DIG(raw))
        source_config=json.loads((archive/"objects"/manifest["files"]["service-config.json"]["sha256"]).read_bytes())
        check("backup fixed configuration records actual TLS listener and key/certificate paths",
              source_config["port"]==source_port and source_config["lan_name"]=="localhost"
              and source_config["tls_key"]==str(source/".state/tls/key.pem")
              and source_config["tls_cert"]==str(source/".state/tls/cert-v2.pem"))
        print("BACKUP_VERIFIED_FILE_COUNTS",report["files"],report["service_files"],"LEDGER_HEAD",report["head"],flush=True)
        print("BACKUP_MANIFEST_SHA256",DIG(manifest_path.read_bytes()),flush=True)
        print("BACKUP_LEDGER_SHA256",state["head_sha256"],flush=True)
        restored=root/"restored"
        store=restore_fixture(restored,archive,manifest)
        check("restored files are distinct physical copies, not source store or hard links",
              store.resolve()!=original.resolve() and all(
              (store/name).stat().st_ino!=(original/name).stat().st_ino
              for name in (ref["path"],path,"http-journal.sqlite3")))
        admission=store/RESTORE_ADMISSION
        script=restored/"ops/requalify-restored-store.py"
        args=(script,"--store",store,"--archive",archive,"--tag",tag)
        metadata=(store/"repo.json").read_bytes();history=(store/"qualification.json").read_bytes()
        check("plain copied snapshot cannot open at another path without explicit admission",
              rejected(restored,restored/"taskpool.py","inspect-store",needle="ext4 数据卷或账本位置已变化")
              and not admission.exists())
        check("explicit offline authorization flag is mandatory",
              rejected(restored,*args,needle="--confirm-restored-copy") and not admission.exists())
        output_file=store/path
        output_file.write_bytes(b"tampered")
        check("changed output refuses admission and leaves no runnable receipt",
              rejected(restored,*args,"--confirm-restored-copy",needle="恢复副本对象摘要不一致")
              and not admission.exists())
        output_file.write_bytes(raw)
        volume=store/"volume-id.json";volume_original=volume.read_bytes()
        volume.write_bytes(b'{"id":"ffffffffffffffffffffffffffffffff"}')
        check("wrong volume marker refuses admission without creating receipt",
              rejected(restored,*args,"--confirm-restored-copy",needle="恢复副本对象摘要不一致")
              and not admission.exists())
        volume.write_bytes(volume_original)
        qualified=run_json(restored,*args,"--confirm-restored-copy")
        check("actual destination performs full new 33 checks with backup and ledger anchors",
              qualified["status"]=="qualified-restored-copy" and qualified["qualification_passed"]==33
              and qualified["ledger_head"]==state["head"] and qualified["ledger_sha256"]==state["head_sha256"]
              and qualified["backup_manifest_sha256"]==DIG(manifest_path.read_bytes()))
        receipt_original=admission.read_bytes();admission_value=json.loads(receipt_original)
        proof_file=store/admission_value["current_qualification_ref"];proof_original=proof_file.read_bytes()
        current_proof=json.loads(proof_original)
        check("new actual qualification separate from immutable historical proof and repo metadata",
              current_proof["identity"]["store"]==str(store.resolve()) and current_proof["passed"]==33
              and (store/"repo.json").read_bytes()==metadata and (store/"qualification.json").read_bytes()==history
              and admission_value["historical_qualification_sha256"]!=admission_value["current_qualification_sha256"])
        check("duplicate admission is refused without overwriting local proof",
              rejected(restored,*args,"--confirm-restored-copy",needle="恢复位置已认证")
              and admission.read_bytes()==receipt_original)
        # Even a self-consistent checksum around invented failed proof must be rejected.
        forged=dict(current_proof,passed=0)
        proof_file.write_bytes(encoded(forged))
        faked=dict(admission_value);faked.pop("receipt_sha256")
        faked["current_qualification_sha256"]=digest(encoded(forged))
        faked["receipt_sha256"]=digest(encoded(faked));admission.write_bytes(encoded(faked))
        check("forged but self-hashed failed proof cannot start the ledger",
              rejected(restored,restored/"taskpool.py","inspect-store",needle="恢复位置资格或原始证据绑定无效"))
        # Remapping the archived old proof/fixture cannot substitute for a new actual probe.
        fake_history=json.loads(history)
        fake_history["identity"]=current_proof["identity"]
        fake_history["fixture"]=str(store/Path(fake_history["fixture"]).name)
        proof_file.write_bytes(encoded(fake_history))
        faked=dict(admission_value);faked.pop("receipt_sha256")
        faked["current_qualification_sha256"]=digest(encoded(fake_history))
        faked["receipt_sha256"]=digest(encoded(faked));admission.write_bytes(encoded(faked))
        check("relabelled historical proof is not accepted as new location qualification",
              rejected(restored,restored/"taskpool.py","inspect-store",needle="恢复位置资格或原始证据绑定无效"))
        proof_file.write_bytes(proof_original);admission.write_bytes(receipt_original)
        volume.write_bytes(b'{"id":"ffffffffffffffffffffffffffffffff"}')
        check("a previously qualified path with changed volume binding is still rejected",
              rejected(restored,restored/"taskpool.py","inspect-store",needle="恢复位置资格或原始证据绑定无效"))
        volume.write_bytes(volume_original)
        # A second never-authorized directory cannot borrow even the actual receipt/probe.
        copied=root/"copied"
        copied_store=restore_fixture(copied,archive,manifest)
        borrowed=copied_store/RESTORE_ADMISSION
        borrowed.parent.mkdir(mode=0o700,exist_ok=True)
        borrowed.write_bytes(receipt_original);borrowed.chmod(0o600)
        borrowed_proof=copied_store/admission_value["current_qualification_ref"]
        borrowed_proof.write_bytes(proof_original);borrowed_proof.chmod(0o600)
        check("copied actual receipt and proof cannot admit a different destination",
              rejected(copied,copied/"taskpool.py","inspect-store",needle="恢复位置资格或原始证据绑定无效"))
        restored_state=command(restored,"inspect-store")
        check("actual restored ledger independently opens same head and no successor claim",
              restored_state["head"]==state["head"] and restored_state["head_sha256"]==state["head_sha256"]
              and restored_state["repo_id"]==state["repo_id"] and restored_state["active_claims"]==state["active_claims"])
        # Use a separate fixed port and actual restored certificate material (not the source files).
        restore_port=free_port((source_port,))
        check("restore listener uses another port",source_port!=restore_port)
        with tls_server(restored,restore_port) as url:
            status,package=fetch(url,"/ai-client.zip",trust)
            check("restored TLS serves exact pinned build client ZIP",status==200 and package==(ROOT/"dist/taskpool-ai-client.zip").read_bytes())
            print("RESTORED_CLIENT_ZIP_SHA256",DIG(package),flush=True)
            # Trust the original synthetic certificate pin, never accept a new one from the restored listener.
            client=DownloadedClient(root/"fresh-successor",url,tokens["worker-b"],package,pin)
            third=DownloadedClient(root/"fresh-third-party",url,tokens["worker-c"],package,pin)
            check("fresh packaged client authenticates over restored TLS",
                  client.cli("whoami")["executor_id"]=="worker-b" and third.cli("whoami")["executor_id"]=="worker-c")
            check("restore before claim has no inherited output or goals",
                  client.no_inherited(tid,ref,path,client.directory/"before"))
            next_claim=client.cli("claim",tid)["claim"]["claim_id"]
            check("successor obtains a distinct current claim from restored ledger",
                  next_claim!=sealed["claim"]["claim_id"] and client.cli("show",tid)["claims"][-1]["claim_id"]==next_claim)
            target=client.directory/"download"
            check("restore download destination initially absent",not target.exists())
            downloaded=client.cli("download",tid,"--output",target)
            view=client.cli("show",tid)
            got={r["path"]:r["sha256"] for r in downloaded["files"]}
            recovered_manifest=(target/ref["path"]).read_bytes();output=(target/path).read_bytes()
            listed=next(item for item in json.loads(recovered_manifest)["outputs"] if item["path"]=="output.md")
            check("ordinary packaged download infers predecessor manifest and verifies exact artifact",
                  got[ref["path"]]==DIG(recovered_manifest)==ref["sha256"]
                  and got[path]==DIG(output)==listed["sha256"]==DIG(raw) and output==raw)
            goals=view["handoff_remaining"]
            check("restored show retains exact required goal without private review details",
                  view["handoff_deliveries"]==[ref] and len(goals)==1 and goals[0]["required"] is True
                  and goals[0]["criterion"]=="ready" and goals[0]["description"]==reason
                  and goals[0]["source_revision"]==revision and goals[0]["source_claim_id"]==sealed["claim"]["claim_id"]
                  and goals[0]["manifest_sha256"]==DIG(recovered_manifest) and not view["delivery_reviews"])
            check("unassigned third party on restored service gets HTTP 404 and no inherited CLI goal",
                  fetch(url,"/v1/artifact?"+urlencode({"path":path}),trust,tokens["worker-c"])[0]==404
                  and third.no_inherited(tid,ref,path,third.directory/"denied"))
            print("RESTORED_DELIVERY_MANIFEST_SHA256",DIG(recovered_manifest),flush=True)
            print("RESTORED_DELIVERY_ARTIFACT_SHA256",DIG(output),flush=True)
        after=command(restored,"inspect-store")
        untouched=command(source,"inspect-store")
        check("restored business writes advance only restored ledger; source head and claims unchanged",
              after["head"]>state["head"] and any(c["claim_id"]==next_claim for c in after["active_claims"])
              and untouched["head"]==state["head"] and untouched["head_sha256"]==state["head_sha256"]
              and untouched["active_claims"]==state["active_claims"]
              and (store/"repo.json").read_bytes()==metadata and (store/"qualification.json").read_bytes()==history
              and DIG(manifest_path.read_bytes())==qualified["backup_manifest_sha256"])
    print("BACKUP_RESTORED_HANDOFF",len(CHECKS),"checks passed",flush=True)

if __name__=="__main__":run()
