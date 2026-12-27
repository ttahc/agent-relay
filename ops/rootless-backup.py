#!/usr/bin/env python3
"""Install and run a user-owned persistent backup timer for an existing rootless Relay container.

No root privileges, container recreation, permission widening, linger changes, or deletion
of archive contents. The current container ID and private bind mount are pinned.
"""
import argparse
from contextlib import contextmanager
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys

DEFAULT_CALENDAR="*-*-* 03:30:00 Asia/Hong_Kong"
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
ID=re.compile(r"[a-f0-9]{64}")

def sha(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return json.dumps(value,sort_keys=True,ensure_ascii=False).encode("utf-8")

def local_user():
    if os.name!="posix" or os.getuid()==0 or os.environ.get("CONTAINER_HOST"):
        raise ValueError("需要本机普通用户的 rootless Podman；不使用 sudo/rootful/远端")

def no_links(path):
    path=Path(path)
    if not path.is_absolute() or any(part.is_symlink() for part in (path,*path.parents)):
        raise ValueError("须使用不经过链接的绝对路径")
    return path

def private_dir(path):
    path=no_links(path)
    info=path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
        raise ValueError("私有目录须由当前普通用户拥有且权限为 0700")
    return path.resolve(strict=True)

def private_file(path):
    path=no_links(path)
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
        raise ValueError("配置/助手文件须为当前用户私有普通文件 0600")
    return path.read_bytes()

def save_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())

def invoke(args,timeout=45,required=True):
    result=subprocess.run([str(x) for x in args],capture_output=True,timeout=timeout)
    if required and result.returncode:
        # Never dump raw Podman inspect, credentials, or backup receipt/stderr.
        raise ValueError(f"{Path(str(args[0])).name} 操作未成功；请核对本机服务状态（退出码 {result.returncode}）")
    return result

def output(args,timeout=45):return invoke(args,timeout).stdout.decode("utf-8").strip()
def system(*args,required=True):return invoke(["systemctl","--user",*args],required=required)
def system_value(*args):return output(["systemctl","--user",*args])

def podman_path():
    value=shutil.which("podman")
    if not value:raise ValueError("本机没有 Podman")
    return str(Path(value).absolute())

def pod(config,*args,timeout=45,required=True):
    return invoke([config["podman"],"--remote=false",*args],timeout,required)

def validate_container(config,check_id=True):
    local_user()
    archive=private_dir(Path(config["archive"]))
    engine=pod(config,"info","--format","{{.Host.Security.Rootless}}").stdout.strip()
    if engine!=b"true":raise ValueError("当前 Podman 不是实际 rootless 本机引擎")
    identity=pod(config,"inspect","--type","container","--format","{{.Id}}",config["container_name"]).stdout.decode().strip()
    if not ID.fullmatch(identity) or (check_id and identity!=config["container_id"]):
        raise ValueError("原容器 ID 已变化；停止备份，重新核对并显式安装")
    mounts=json.loads(pod(config,"inspect","--format","{{json .Mounts}}",identity).stdout)
    backups=[row for row in mounts if row.get("Destination")=="/backup"]
    data=[row for row in mounts if row.get("Destination")=="/app/.state"]
    if (len(backups)!=1 or backups[0].get("Type")!="bind" or backups[0].get("RW") is not True
            or no_links(Path(backups[0]["Source"])).resolve()!=archive):
        raise ValueError("实际容器必须显式将指定私有归档目录读写 bind 到 /backup")
    if len(data)!=1 or data[0].get("Type") not in ("bind","volume") or data[0].get("RW") is not True:
        raise ValueError("实际容器须有独立持久读写 /app/.state 数据挂载")
    data_path=no_links(Path(data[0]["Source"])).resolve()
    if archive.is_relative_to(data_path) or data_path.is_relative_to(archive):
        raise ValueError("归档目录不得等于、包含或位于活动数据目录")
    if pod(config,"inspect","--format","{{.State.Running}}",identity).stdout.strip()!=b"true":
        raise ValueError("已固定容器没有运行")
    probe=json.loads(pod(config,"exec",identity,"python","-B","-c",
        "import os,stat,json,pathlib;a=pathlib.Path('/backup');d=pathlib.Path('/app/.state');s=a.stat();t=d.stat();print(json.dumps({'uid':os.getuid(),'owner':s.st_uid,'mode':stat.S_IMODE(s.st_mode),'link':a.is_symlink(),'same':(s.st_dev,s.st_ino)==(t.st_dev,t.st_ino)}))").stdout)
    if probe["uid"]==0 or probe["owner"]!=probe["uid"] or probe["mode"]!=0o700 or probe["link"] or probe["same"]:
        raise ValueError("容器普通服务用户不能以私有0700访问独立 /backup；请核对UID映射")
    current=json.loads(pod(config,"exec",identity,"python","-B","/app/taskpool.py","upgrade-control","status").stdout)
    if current.get("ok") is not True or current.get("phase") not in ("running","draining"):
        raise ValueError("Agent Relay 服务未处于可生成一致性备份的阶段")
    return identity

def paths(name):
    if not NAME.fullmatch(name):raise ValueError("容器名称格式无效")
    base=no_links(Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config"))
    installation=base/"agent-relay/rootless-backup"/name
    unit_dir=base/"systemd/user"
    stem="agent-relay-rootless-backup-"+name
    return installation,unit_dir/(stem+".service"),unit_dir/(stem+".timer")

def quote_unit(value):
    value=str(value)
    if any(ord(c)<32 for c in value):raise ValueError("systemd 参数不能包含控制字符")
    return '"'+value.replace("\\","\\\\").replace('"','\\"').replace("%","%%").replace("$","$$")+'"'

def unit_bytes(config,installation):
    helper=installation/"rootless-backup.py";config_path=installation/"config.json"
    service=("[Unit]\nDescription=Agent Relay private rootless online backup\n\n"
             "[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=infinity\n"
             "ExecStart="+" ".join(quote_unit(x) for x in (config["python"],"-B",helper,"run","--config",config_path))+"\n")
    timer=("[Unit]\nDescription=Agent Relay private rootless backup calendar\n\n[Timer]\n"
           "OnCalendar="+config["calendar"]+"\nPersistent=true\nAccuracySec=1min\n"
           "Unit=agent-relay-rootless-backup-"+config["container_name"]+".service\n\n[Install]\nWantedBy=timers.target\n")
    return service.encode(),timer.encode()

def config_for(name,archive,calendar):
    local_user()
    if not NAME.fullmatch(name):raise ValueError("容器名称格式无效")
    if not calendar or any(ord(c)<32 or c in "%$" for c in calendar):raise ValueError("日程格式无效")
    invoke(["systemd-analyze","calendar",calendar])
    config={"schema":1,"container_name":name,"archive":str(private_dir(archive)),
            "calendar":calendar,"podman":podman_path(),"python":str(Path(sys.executable).absolute()),
            "helper_sha256":sha(Path(__file__).read_bytes()),
            "verifier_sha256":sha(Path(__file__).with_name("verify-backup.py").read_bytes())}
    config["container_id"]=validate_container(config,check_id=False)
    return config

def loaded_fragment(unit):
    result=system("show",unit,"-p","FragmentPath","--value",required=False)
    return result.stdout.decode().strip()

def existing_files(config,installation,service,timer):
    expected_service,expected_timer=unit_bytes(config,installation)
    recorded=json.loads(private_file(installation/"config.json"))
    if (recorded!=config or sha(private_file(installation/"rootless-backup.py"))!=config["helper_sha256"]
            or sha(private_file(installation/"verify-backup.py"))!=config["verifier_sha256"]
            or private_file(service)!=expected_service or private_file(timer)!=expected_timer):
        raise ValueError("已存在不同或不完整配置；不覆盖，先核对并卸载本入口")

def install(name,archive,calendar):
    config=config_for(name,archive,calendar)
    installation,service,timer=paths(name)
    if not system_value("show","--property=Version","--value"):
        raise ValueError("没有可用的既有 systemd 用户管理器")
    if installation.exists() or service.exists() or timer.exists():
        if not all(path.exists() for path in (installation,service,timer)):
            raise ValueError("存在同名或不完整安装；不覆盖")
        private_dir(installation);existing_files(config,installation,service,timer)
        for path in (service,timer):
            if loaded_fragment(path.name)!=str(path):raise ValueError("当前加载单元不是已核对的本入口")
        # Explicit install again may re-enable the identical timer, but never rewrite it.
        system("enable","--now",timer.name)
        if system_value("is-enabled",timer.name)!="enabled" or system_value("is-active",timer.name)!="active":
            raise ValueError("同配置定时器未启用")
        print(json.dumps({"status":"already-configured","timer":timer.name,"config":str(installation/"config.json")},ensure_ascii=False))
        return
    for path in (installation,service,timer):no_links(path)
    for path in (service,timer):
        if loaded_fragment(path.name):raise ValueError("存在同名外部单元；不覆盖或遮蔽")
    installation.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    no_links(installation.parent);installation.mkdir(mode=0o700)
    service.parent.mkdir(parents=True,exist_ok=True)
    no_links(service.parent)
    made=[]
    try:
        expected_service,expected_timer=unit_bytes(config,installation)
        files=[(installation/"config.json",encoded(config)),
               (installation/"rootless-backup.py",Path(__file__).read_bytes()),
               (installation/"verify-backup.py",Path(__file__).with_name("verify-backup.py").read_bytes()),
               (service,expected_service),(timer,expected_timer)]
        for path,raw in files:save_new(path,raw);made.append(path)
        system("daemon-reload")
        for path in (service,timer):
            if loaded_fragment(path.name)!=str(path):raise ValueError("用户管理器未加载预期单元路径")
        system("enable","--now",timer.name)
        if system_value("is-enabled",timer.name)!="enabled" or system_value("is-active",timer.name)!="active":
            raise ValueError("定时器未实际启用")
    except BaseException:
        # Only roll back files we created, and never terminate a backup in progress.
        if timer in made:system("disable","--now",timer.name,required=False)
        state=system("is-active",service.name,required=False).stdout.decode().strip()
        if state not in ("active","activating","deactivating","reloading"):
            for path in reversed(made):path.unlink(missing_ok=True)
            try:installation.rmdir()
            except OSError:pass
            system("daemon-reload",required=False)
        raise
    print(json.dumps({"status":"installed","timer":timer.name,"config":str(installation/"config.json")},ensure_ascii=False))

@contextmanager
def lock(installation):
    private_dir(installation)
    path=no_links(installation/"backup.lock")
    fd=os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"r+b") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError("备份锁权限无效")
        try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as e:raise ValueError("本入口已在生成备份；不启动第二次") from e
        yield

def run(config_path):
    local_user();config_path=no_links(config_path);installation=private_dir(config_path.parent)
    with lock(installation):
        config=json.loads(private_file(config_path));verifier=installation/"verify-backup.py"
        if (config.get("schema")!=1 or not NAME.fullmatch(config["container_name"])
                or sha(private_file(installation/"rootless-backup.py"))!=config["helper_sha256"]
                or sha(private_file(verifier))!=config["verifier_sha256"]):
            raise ValueError("安装助手或验证器已变化；不能将备份宣布为成功")
        identity=validate_container(config)
        tag=datetime.datetime.now(datetime.timezone.utc).strftime("daily-%Y%m%d-%H%M%S-")+secrets.token_hex(6)
        # Print the unique attempt tag before call, never a raw receipt or credentials.
        print("Backup attempt: tag="+tag,flush=True)
        try:
            receipt=json.loads(pod(config,"exec",identity,"python","-B","/app/taskpool.py","upgrade-control","backup",
                                   "--archive","/backup","--tag",tag,"--timeout","30",timeout=360).stdout)
            if (receipt.get("ok") is not True or receipt.get("status")!="backed_up"
                    or receipt.get("manifest")!="/backup/"+tag+".json"):
                raise ValueError("未确认原编号备份回执")
            spec=importlib.util.spec_from_file_location("relay_backup_verifier",verifier)
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            checked=module.verify(config["archive"],tag)
            if (checked["head"]!=receipt["head"] or checked["files"]!=receipt["files"]
                    or checked["service_files"]!=receipt["service_file_count"]):
                raise ValueError("原回执与完整核验不一致")
        except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as error:
            raise ValueError("Backup not confirmed; inspect the original tag "+tag+" and retained archive; do not retry a new tag blindly.") from error
        print("Backup succeeded: tag="+tag+" head="+str(checked["head"])+" snapshot="+checked["snapshot"]
              +" files="+str(checked["files"])+" tls_files="+str(checked["service_files"]),flush=True)

def uninstall(name):
    local_user();installation,service,timer=paths(name);private_dir(installation)
    config=json.loads(private_file(installation/"config.json"))
    if config["container_name"]!=name:raise ValueError("安装配置身份不匹配")
    existing_files(config,installation,service,timer)
    for path in (service,timer):
        if loaded_fragment(path.name)!=str(path):raise ValueError("当前加载单元不是本入口")
    # Stop the timer, not the service; no ongoing snapshot is interrupted.
    system("disable","--now",timer.name)
    state=system("is-active",service.name,required=False).stdout.decode().strip()
    if state not in ("inactive","failed"):raise ValueError("备份服务仍在运行或状态未确认；定时器已停，待结束后重试卸载")
    if state=="failed":system("reset-failed",service.name,required=False)
    with lock(installation):
        # Clean only this stopped persistent timer's own stamp when the manager supports it.
        if system("clean","--what=state",timer.name,required=False).returncode:
            print("当前用户管理器未确认清理原定时状态；未手工删除其他状态文件",file=sys.stderr)
        for path in (service,timer,installation/"config.json",installation/"rootless-backup.py",installation/"verify-backup.py"):
            path.unlink()
        (installation/"backup.lock").unlink()
    try:installation.rmdir()
    except OSError:pass
    system("daemon-reload")
    print(json.dumps({"status":"uninstalled","timer":timer.name,"archive_retained":True},ensure_ascii=False))

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="action",required=True)
    p=sub.add_parser("install");p.add_argument("--container",required=True);p.add_argument("--archive",type=Path,required=True);p.add_argument("--calendar",default=DEFAULT_CALENDAR)
    p=sub.add_parser("run");p.add_argument("--config",type=Path,required=True)
    p=sub.add_parser("uninstall");p.add_argument("--container",required=True)
    args=parser.parse_args()
    try:
        if args.action=="install":install(args.container,args.archive,args.calendar)
        elif args.action=="run":run(args.config)
        else:uninstall(args.container)
        return 0
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as error:
        print(str(error),file=sys.stderr);return 1

if __name__=="__main__":sys.exit(main())
