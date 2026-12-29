// Native OS owner approval; reviewed executable becomes the existing LaunchAgent
// owner and remains alive for the fixed private worker. No credentials collected.
import Foundation
import LocalAuthentication
import CryptoKit
import Darwin

func fail() -> Never { exit(1) }
func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
let args = CommandLine.arguments
if args.count == 2 && args[1] == "--self-test" {
    // Build/load check only; never claims real user authentication in CI.
    print("Native macOS approval framework linked")
    exit(0)
}
guard args.count == 3, !args[1].isEmpty, args[2].count == 64 else { fail() }
let manifest = URL(fileURLWithPath: args[1]).standardizedFileURL
let dir = manifest.deletingLastPathComponent()
let worker = dir.appendingPathComponent("native_owner_worker.py")
let runtimeRoot = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery")
guard dir.deletingLastPathComponent().path == runtimeRoot.path,
      dir.lastPathComponent.hasPrefix("normal-reader-maintenance-"),
      dir.resolvingSymlinksInPath().path == dir.path else { fail() }
let markers = dir.appendingPathComponent("boot-stage.jsonl")
func mark(_ phase: String, held: Bool = false) -> Bool {
    // Restricted fixed phase labels only. Do not write LAContext error strings,
    // secrets, native results or any user-supplied diagnostic content.
    let names: Set<String> = ["helper_entered", "helper_plan_verified", "os_auth_unavailable", "os_auth_requested", "os_auth_approved", "os_auth_refused", "os_auth_timeout", "os_auth_user_cancel", "os_auth_system_cancel", "os_auth_failed", "os_auth_not_interactive", "worker_spawned", "worker_spawn_failed", "worker_exit_zero", "worker_exit_nonzero"]
    guard names.contains(phase) else { return false }
    let fd = Darwin.open(markers.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return false }
    defer { Darwin.close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_uid == getuid(), (st.st_mode & S_IFMT) == S_IFREG, (st.st_mode & 0o077) == 0 else { return false }
    let line = "{\"phase\":\"" + phase + "\",\"held\":" + (held ? "true" : "false") + ",\"time\":" + String(Int(Date().timeIntervalSince1970)) + "}\n"
    let raw = Array(line.utf8)
    return raw.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, raw.count) == raw.count } && fsync(fd) == 0
}
guard mark("helper_entered") else { fail() }
guard manifest.path == args[1], let data = try? Data(contentsOf: manifest), data.count <= 131072,
      digest(data) == args[2], let plan = try? JSONSerialization.jsonObject(with: data) as? [String:Any],
      plan["scope"] as? String == "existing_read_only", plan["writer_enabled"] as? Bool == false,
      plan["label"] as? String == "tw.pokadot.ragflow.g254-reader",
      let workerDigest = plan["worker_sha256"] as? String,
      let workerBytes = try? Data(contentsOf: worker), digest(workerBytes) == workerDigest,
      let python = plan["python"] as? String, python.hasPrefix("/Library/Frameworks/Python.framework/Versions/") else { fail() }
guard mark("helper_plan_verified") else { fail() }
let context = LAContext()
context.localizedCancelTitle = "取消唯讀復原"
var err: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { _ = mark("os_auth_unavailable", held: true); fail() }
let gate = DispatchSemaphore(value: 0)
var approved = false
var resultPhase = "os_auth_refused"
guard mark("os_auth_requested") else { fail() }
context.evaluatePolicy(.deviceOwnerAuthentication,
    localizedReason: "復原原有 RAGFlow 唯讀查詢，只重啟既有第七個私網轉接器；其餘六個服務及資料不變。") { ok, error in
    approved = ok
    if ok { resultPhase = "os_auth_approved" }
    else if let e = error as? LAError {
        switch e.code {
        case .userCancel: resultPhase = "os_auth_user_cancel"
        case .systemCancel, .appCancel: resultPhase = "os_auth_system_cancel"
        case .authenticationFailed: resultPhase = "os_auth_failed"
        case .notInteractive: resultPhase = "os_auth_not_interactive"
        default: resultPhase = "os_auth_refused"
        }
    }
    gate.signal()
}
if gate.wait(timeout: .now() + 120) != .success { _ = mark("os_auth_timeout", held: true); context.invalidate(); fail() }
guard mark(resultPhase, held: !approved), approved else { context.invalidate(); fail() }
// Re-read the exact files after owner confirmation, before creating the worker.
guard let current = try? Data(contentsOf: manifest), digest(current) == args[2],
      let currentWorker = try? Data(contentsOf: worker), digest(currentWorker) == workerDigest else { fail() }
let child = Process()
child.executableURL = URL(fileURLWithPath:python)
child.arguments = ["-I", "-B", worker.path, manifest.path, args[2]]
child.environment = ["PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "HOME":NSHomeDirectory()]
child.standardInput = FileHandle.nullDevice
child.standardOutput = FileHandle.nullDevice
child.standardError = FileHandle.nullDevice
// No reusable approval marker: the authenticated live helper remains the parent.
do { try child.run(); guard mark("worker_spawned") else { child.terminate(); fail() }; child.waitUntilExit(); _ = mark(child.terminationStatus == 0 ? "worker_exit_zero" : "worker_exit_nonzero", held: child.terminationStatus != 0); context.invalidate(); exit(child.terminationStatus) }
catch { _ = mark("worker_spawn_failed", held: true); context.invalidate(); fail() }
