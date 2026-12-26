#!/usr/bin/env python3
"""Offline admission of a manually reconstructed, strictly verified ext4 backup.

This does not restore files or change repo.json/ledger history. Only the local
service account may run it, with the old service stopped and isolated.
"""
import argparse,importlib.util,json,os,re,sqlite3,stat,sys,uuid
from contextlib import closing
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from pool.backup import RUNTIME,fingerprint,service_restore_targets
from pool.service import exclusive
from pool.storage import Ext4Ledger,RESTORE_ADMISSION,ext4_identity,restored_anchor
from 协作存储 import digest,encoded,publish,read_json,safe
from 账本前提探针 import qualify

def verified_archive(archive,tag):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}",tag):
        raise ValueError("恢复快照名称无效")
    spec=importlib.util.spec_from_file_location("backup_verifier",Path(__file__).with_name("verify-backup.py"))
    verifier=importlib.util.module_from_spec(spec);spec.loader.exec_module(verifier)
    manifest_path=archive/(tag+".json")
    if archive.is_symlink() or any(p.is_symlink() for p in archive.parents) or manifest_path.is_symlink() or not manifest_path.is_file() or manifest_path.stat().st_size>16*1024*1024:
        raise ValueError("恢复快照清单不存在或无效")
    before=manifest_path.read_bytes()
    report=verifier.verify(archive,tag)
    if manifest_path.read_bytes()!=before:
        raise ValueError("恢复快照清单已变化")
    manifest=json.loads(before)
    if manifest["format"]!=1 or report["head"]!=manifest["ledger_head"]:
        raise ValueError("恢复快照格式不支持")
    return manifest,digest(before)

def check_objects(store,manifest):
    # The admission is only for an exact, previously checked snapshot. No new
    # writes, reconstructed metadata, extra database journals or imported proof.
    expected=set(manifest["files"])
    actual=set()
    for path in store.rglob("*"):
        rel=path.relative_to(store).as_posix()
        if path.is_symlink():raise ValueError("恢复目录包含链接")
        if rel.split("/")[0]==".runtime" or rel in RUNTIME:continue
        if path.is_file():actual.add(rel)
        elif not path.is_dir():raise ValueError("恢复目录包含非普通对象")
    if actual!=expected:
        raise ValueError("恢复目录并非完整原快照；未认证")
    targets={name:safe(store,name) for name in expected}
    tls=service_restore_targets(store,manifest["service_files"])
    for rows,paths in ((manifest["files"],targets),(manifest["service_files"],tls)):
        for name,row in rows.items():
            path=paths[name]
            if path.stat().st_size!=row["bytes"] or fingerprint(path)!=row["sha256"]:
                raise ValueError("恢复副本对象摘要不一致；未认证")

def admit(store,archive,tag):
    if os.name!="posix" or not store.is_absolute() or not archive.is_absolute():
        raise ValueError("仅接受本机 ext4 私有绝对恢复目录与归档")
    # Validate original path components before resolving; never follow links.
    safe(store,"repo.json")
    if not store.is_dir() or store.stat().st_uid!=os.getuid() or stat.S_IMODE(store.stat().st_mode)&0o077:
        raise ValueError("恢复目录须为当前服务用户的私有目录")
    if archive.resolve().is_relative_to(store.resolve()) or store.resolve().is_relative_to(archive.resolve()):
        raise ValueError("恢复目录与归档须相互独立")
    store=store.resolve()
    with exclusive(store),exclusive(store,"service-writer.lock"):
        admission=safe(store,RESTORE_ADMISSION)
        if admission.exists():raise ValueError("恢复位置已认证；不覆盖原记录")
        manifest,manifest_sha=verified_archive(archive,tag)
        check_objects(store,manifest)
        with closing(sqlite3.connect(safe(store,"http-journal.sqlite3").as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchone()!=("ok",):
                raise ValueError("恢复 SQLite 一致性校验未通过")
        desk=Ext4Ledger(store)
        meta=desk.meta
        historical=meta["qualification"]
        if digest(encoded(historical))!=meta["qualification_sha256"]:
            raise ValueError("原始资格证明已变化")
        identity=ext4_identity(store)
        if identity==historical.get("identity"):
            raise ValueError("原位置资格仍适用，不执行恢复位置认证")
        snap=desk.read()  # No service or business writes; verify the original full chain.
        if snap["halted"] or snap["head"]!=manifest["ledger_head"] or snap["sha256"]!=manifest["ledger_sha256"]:
            raise ValueError("恢复账本头与已核对快照不一致")
        # New real P/V1/V3/V4 qualification. Do not alter or replace historical
        # qualification.json, repo.json, volume-id.json or existing ledger events.
        ref=".runtime/restore-probe-"+uuid.uuid4().hex+".json"
        report=safe(store,ref)
        result=qualify(store,report,ext4_identity)
        proof=read_json(report)
        if (result["passed"]!=33 or result["failed"]!=0 or proof.get("passed")!=33
                or proof.get("failed")!=0 or proof.get("identity")!=identity
                or any(proof.get(key)!="passed" for key in ("V1","V3","V4"))
                or ext4_identity(store)!=identity):
            raise ValueError("恢复位置资格未通过")
        # Do not admit if anything in the immutable genesis or ledger changed meanwhile.
        fresh=Ext4Ledger(store)
        after=fresh.read()
        if fresh.meta!=meta or after["halted"] or (after["head"],after["sha256"])!=(snap["head"],snap["sha256"]):
            raise ValueError("恢复位置认证期间账本已变化")
        restored_anchor(store,snap["head"],snap["sha256"])
        receipt={"schema":1,"repository_sha256":digest(encoded(meta)),
                 "historical_qualification_sha256":meta["qualification_sha256"],
                 "backup_manifest_sha256":manifest_sha,"ledger_head":snap["head"],"ledger_sha256":snap["sha256"],
                 "identity":identity,"current_qualification_ref":ref,
                 "current_qualification_sha256":digest(encoded(proof))}
        receipt["receipt_sha256"]=digest(encoded(receipt))
        # Last step, atomically create only. This local evidence is excluded from
        # future snapshots and cannot grant access to another destination path.
        if not publish(admission,encoded(receipt)):
            raise ValueError("恢复位置记录已存在；不覆盖")
        return {"status":"qualified-restored-copy","qualification_passed":result["passed"],
                "ledger_head":snap["head"],"ledger_sha256":snap["sha256"],
                "backup_manifest_sha256":manifest_sha,"current_qualification_sha256":receipt["current_qualification_sha256"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store",type=Path,required=True)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--tag",required=True)
    parser.add_argument("--confirm-restored-copy",action="store_true",required=True,
                        help="确认恢复副本独立、原服务已经停止、不会同时运行相同仓库的两个写者")
    args=parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(admit(args.store,args.archive,args.tag),ensure_ascii=False))
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AssertionError,sqlite3.Error) as error:
        print(str(error),file=sys.stderr)
        return 1

if __name__=="__main__":sys.exit(main())
