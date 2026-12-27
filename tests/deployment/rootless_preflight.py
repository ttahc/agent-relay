#!/usr/bin/env python3
"""Observe an actual standard Ubuntu hosted runner; never change host security or linger."""
import json,os,shutil,stat,subprocess,sys,tempfile,time
from pathlib import Path

def probe(label,args,timeout=20):
    try:
        result=subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=timeout)
        print(json.dumps({"probe":label,"exit":result.returncode,"stdout":result.stdout.strip()[-2400:],
                          "stderr":result.stderr.strip()[-2400:]},ensure_ascii=False),flush=True)
        return result
    except (OSError,subprocess.TimeoutExpired) as error:
        print(json.dumps({"probe":label,"blocked":type(error).__name__,"message":str(error)[:500]},ensure_ascii=False),flush=True)
        return None

def run():
    uid,gid=os.getuid(),os.getgid()
    print("HOST_OS",Path("/etc/os-release").read_text().splitlines()[0],flush=True)
    probe("actual host release",["sh","-c",'. /etc/os-release; printf "%s %s\n" "$ID" "$VERSION_ID"'])
    probe("actual PID1",["ps","-p","1","-o","comm="])
    print("HOST_USER_ID",uid,gid,"UIDMAP_HELPERS",bool(shutil.which("newuidmap")),bool(shutil.which("newgidmap")),flush=True)
    name=probe("current login user",["id","-un"]).stdout.strip()
    for file in ("/etc/subuid","/etc/subgid"):
        rows=[line for line in Path(file).read_text().splitlines() if line.split(":",1)[0] in (name,str(uid))] if Path(file).is_file() else []
        print("SUBORDINATE_MAPPING",file,rows,flush=True)
    runtime=Path("/run/user")/str(uid)
    runtime_exists=runtime.is_dir()
    runtime_ok=runtime_exists and runtime.stat().st_uid==uid
    print("USER_RUNTIME",runtime,"exists",runtime_exists,"owned",runtime_ok,"bus_socket",
          (runtime/"bus").is_socket(),"env_present",bool(os.environ.get("XDG_RUNTIME_DIR")),flush=True)
    # Only use an already-existing, owned runtime directory; never create/enable one.
    if runtime_ok and (runtime/"bus").is_socket() and not os.environ.get("XDG_RUNTIME_DIR"):
        os.environ["XDG_RUNTIME_DIR"]=str(runtime)
    probe("existing loginctl user facts",["loginctl","show-user",name,"-p","Linger","-p","State","-p","RuntimePath"])
    probe("systemd actual version",["systemctl","--version"])
    manager=probe("existing user systemd manager",["systemctl","--user","show","--property=Version","--value"])
    probe("existing user manager state",["systemctl","--user","is-system-running"])
    manager_ok=manager is not None and manager.returncode==0 and bool(manager.stdout.strip())
    podman=shutil.which("podman")
    rootless=False;namespace=False
    if podman and uid!=0 and not os.environ.get("CONTAINER_HOST"):
        probe("actual podman version",[podman,"version"])
        info=probe("actual local rootless engine info",[podman,"--remote=false","info","--format","{{.Host.Security.Rootless}} {{.Host.CgroupManager}} {{.Store.GraphDriverName}}"])
        rootless=info is not None and info.returncode==0 and info.stdout.split()[:1]==["true"]
        if rootless:
            ns=probe("actual Podman user namespace mapping",[podman,"--remote=false","unshare","cat","/proc/self/uid_map","/proc/self/gid_map"])
            namespace=ns is not None and ns.returncode==0
    else:print("PODMAN_BLOCKED", "missing local Podman or nonordinary-user/remote configuration",flush=True)
    parent=Path(os.environ["TASKPOOL_VERIFY_TMP"])
    mount=probe("actual private bind candidate filesystem",["findmnt","-T",parent,"-n","-o","FSTYPE"])
    ext4=mount is not None and mount.returncode==0 and mount.stdout.strip()=="ext4"
    marker_ok=False
    if manager_ok and shutil.which("systemd-run"):
        with tempfile.TemporaryDirectory(dir=parent,prefix="timer-preflight-") as tmp:
            marker=Path(tmp)/"marker"
            unit="relay-cloud-marker-"+os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
            timer=unit+".timer";service=unit+".service"
            created=probe("actual transient user timer",["systemd-run","--user","--unit",unit,
                       "--on-active=3s","--timer-property=AccuracySec=1s","--property=Type=oneshot",
                       "--property=RemainAfterExit=yes","--property=UMask=0077","/usr/bin/touch",marker])
            try:
                if created is not None and created.returncode==0:
                    deadline=time.monotonic()+20
                    while not marker.exists() and time.monotonic()<deadline:time.sleep(0.25)
                    state=probe("actual timer activation evidence",["systemctl","--user","show",timer,"-p","LastTriggerUSec","-p","Result","-p","ActiveState"])
                    result=probe("actual triggered service evidence",["systemctl","--user","show",service,"-p","Result","-p","ExecMainStatus","-p","ExecMainStartTimestamp","-p","ExecMainExitTimestamp"])
                    marker_ok=(marker.exists() and state is not None and state.returncode==0
                               and any(line.startswith("LastTriggerUSec=") and line.partition("=")[2].strip() not in ("","n/a","0") for line in state.stdout.splitlines())
                               and result is not None and result.returncode==0 and "Result=success" in result.stdout
                               and "ExecMainStatus=0" in result.stdout and marker.stat().st_uid==uid)
                    print("TRANSIENT_MARKER_TIMER",marker_ok,"marker_mode",oct(stat.S_IMODE(marker.stat().st_mode)) if marker.exists() else None,flush=True)
            finally:probe("remove only fixture transient units",["systemctl","--user","stop",timer,service])
    else:print("TIMER_BLOCKED","no existing user manager; no linger or host service changes",flush=True)
    print("ROOTLESS_PREFLIGHT_RESULT",json.dumps({"scope":"isolated host capability preflight, not production","uid":uid,"rootless_engine":rootless,
          "rootless_namespace":namespace,"private_ext4":ext4,"user_manager":manager_ok,"transient_marker_timer":marker_ok}),flush=True)
    return 0 if rootless and namespace and ext4 and marker_ok else 1

if __name__=="__main__":sys.exit(run())
