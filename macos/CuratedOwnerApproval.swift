// One-shot native owner authorization for the explicitly bounded curated scope.
// No launchd changes, persistent authorization, token extraction or registry action.
// The live worker and independently verified fallback must already exist; this
// source alone never supplies either provider. The existing read-only helper is unchanged.
import Foundation
import LocalAuthentication
import CryptoKit
import Darwin

func held() -> Never { exit(1) }
func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format:"%02x", $0) }.joined() }
func isSHA(_ value: String) -> Bool { value.count == 64 && value.allSatisfy { "0123456789abcdef".contains($0) } }
func pinned(_ path: URL, _ digest: String, _ max: Int) -> Data? {
    guard isSHA(digest), path.path == path.resolvingSymlinksInPath().path else { return nil }
    let fd = Darwin.open(path.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { return nil }
    defer { Darwin.close(fd) }
    var before = stat(), after = stat(), current = stat()
    guard fstat(fd,&before)==0, (before.st_mode&S_IFMT)==S_IFREG, before.st_uid==getuid(),
          (before.st_mode&0o077)==0, before.st_nlink==1, before.st_size>0, before.st_size<=max else { return nil }
    let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:false)
    guard let bytes=try? handle.read(upToCount:max+1) else { return nil }
    guard bytes.count==before.st_size, fstat(fd,&after)==0, lstat(path.path,&current)==0,
          before.st_dev==after.st_dev, before.st_ino==after.st_ino, after.st_dev==current.st_dev, after.st_ino==current.st_ino,
          before.st_size==after.st_size, after.st_size==current.st_size,
          before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec,before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec,
          after.st_mtimespec.tv_sec==current.st_mtimespec.tv_sec,after.st_mtimespec.tv_nsec==current.st_mtimespec.tv_nsec,
          hash(bytes)==digest else { return nil }
    return bytes
}
let args=CommandLine.arguments
if args.count==2 && args[1]=="--self-test" {
    print("Native bounded curated LocalAuthentication framework linked; no authority acquired")
    exit(0)
}
let operation="existing_curated_22_automatic_append"
let allowed=["read","add_exact_revision","parse_exact_revision","activate_verified_revision"]
let denied=["delete","overwrite","new_dataset","new_account","new_key","new_listener","new_service","outside_curated_scope"]
guard args.count==3, isSHA(args[2]) else { held() }
let manifest=URL(fileURLWithPath:args[1]).standardizedFileURL
let bundle=manifest.deletingLastPathComponent()
let root=URL(fileURLWithPath:NSHomeDirectory()).appendingPathComponent("MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery")
let worker=bundle.appendingPathComponent("curated_owner_worker.py")
let rollback=bundle.appendingPathComponent("independent-active-rollback.json")
guard manifest.path==args[1], bundle.deletingLastPathComponent().path==root.path,
      bundle.lastPathComponent.hasPrefix("normal-curated-maintenance-"),bundle.path==bundle.resolvingSymlinksInPath().path,
      let raw=pinned(manifest,args[2],131072),let plan=try? JSONSerialization.jsonObject(with:raw) as? [String:Any],
      plan["label"] as? String=="tw.pokadot.ragflow.g254-reader",plan["scope"] as? String==operation,
      plan["writer_enabled"] as? Bool==true,
      let scope=plan["curated_scope"] as? [String:Any],scope["scope"] as? String==operation,scope["writer_enabled"] as? Bool==true,
      scope["interval_seconds"] as? Int==600,scope["operations"] as? [String]==allowed,scope["deny"] as? [String]==denied,
      scope["retain_originals"] as? Bool==true,scope["per_item_permit"] as? Bool==true,
      scope["native_readback_required"] as? Bool==true,scope["historic_automatic_replay"] as? Bool==false,
      let scopeBytes=try? JSONSerialization.data(withJSONObject:scope,options:[.sortedKeys,.withoutEscapingSlashes]),
      plan["curated_scope_sha"] as? String==hash(scopeBytes),
      let workerSha=plan["worker_sha256"] as? String,pinned(worker,workerSha,8388608) != nil,
      let rollbackSha=plan["independent_rollback_sha256"] as? String,pinned(rollback,rollbackSha,131072) != nil,
      let python=plan["python"] as? String,python=="/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12" else { held() }
// Require this exact one-shot helper to be the current same-label registered
// process, rather than a manually run executable or background authorization.
func sameRegisteredOwner() -> Bool {
    let descriptor=URL(fileURLWithPath:NSHomeDirectory()).appendingPathComponent("Library/LaunchAgents/tw.pokadot.ragflow.g254-reader.plist")
    guard let raw=try? Data(contentsOf:descriptor),raw.count<=131072,
          let cfg=try? PropertyListSerialization.propertyList(from:raw,format:nil) as? [String:Any],
          cfg["Label"] as? String=="tw.pokadot.ragflow.g254-reader",
          cfg["ProgramArguments"] as? [String]==[bundle.appendingPathComponent("curated-owner-approval").path,manifest.path,args[2]],
          cfg["RunAtLoad"] as? Bool==false,cfg["KeepAlive"] as? Bool==false else { return false }
    let p=Process();p.executableURL=URL(fileURLWithPath:"/bin/launchctl")
    p.arguments=["print","gui/"+String(getuid())+"/tw.pokadot.ragflow.g254-reader"]
    let pipe=Pipe();p.standardOutput=pipe;p.standardError=FileHandle.nullDevice;p.standardInput=FileHandle.nullDevice
    do { try p.run();let bytes=pipe.fileHandleForReading.readDataToEndOfFile();p.waitUntilExit()
        guard bytes.count<=131072,p.terminationStatus==0,let text=String(data:bytes,encoding:.utf8) else { return false }
        let lines=text.split(separator:"\n").map { $0.trimmingCharacters(in:.whitespacesAndNewlines) }
        return lines.filter { $0.hasPrefix("pid = ") }==["pid = "+String(getpid())] && lines.filter { $0.hasPrefix("path = ") }==["path = "+descriptor.path] && lines.contains("state = running")
    } catch { return false }
}
guard sameRegisteredOwner() else { held() }
// Identity only, not RAGFlow dataset permission. The child independently checks
// the original owner, exact scoped stock and actual independent fallback.
let context=LAContext()
context.localizedCancelTitle="取消同步復原"
var err:NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthentication,error:&err) else { held() }
let gate=DispatchSemaphore(value:0)
var approved=false
context.evaluatePolicy(.deviceOwnerAuthentication,localizedReason:"恢復原 RAGFlow 的22份既有來源，每10分鐘僅新增、解析並啟用已驗證異動，保留歷史。不新增帳戶、金鑰、資料集或服務。") { ok,_ in
    approved=ok;gate.signal()
}
if gate.wait(timeout:.now()+120) != .success { context.invalidate();held() }
guard approved else { context.invalidate();held() }
guard sameRegisteredOwner(),pinned(manifest,args[2],131072) != nil,pinned(worker,workerSha,8388608) != nil,pinned(rollback,rollbackSha,131072) != nil else { context.invalidate();held() }
let child=Process();child.executableURL=URL(fileURLWithPath:python)
child.arguments=["-I","-B",worker.path,manifest.path,args[2]]
child.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","HOME":NSHomeDirectory()]
child.standardInput=FileHandle.nullDevice;child.standardOutput=FileHandle.nullDevice;child.standardError=FileHandle.nullDevice
// No reusable approval marker. The authenticated parent remains alive.
do { try child.run();child.waitUntilExit();context.invalidate();exit(child.terminationStatus) }
catch { context.invalidate();held() }
