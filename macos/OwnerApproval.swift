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
guard manifest.path == args[1], let data = try? Data(contentsOf: manifest), data.count <= 131072,
      digest(data) == args[2], let plan = try? JSONSerialization.jsonObject(with: data) as? [String:Any],
      plan["scope"] as? String == "existing_read_only", plan["writer_enabled"] as? Bool == false,
      plan["label"] as? String == "tw.pokadot.ragflow.g254-reader",
      let workerDigest = plan["worker_sha256"] as? String,
      let workerBytes = try? Data(contentsOf: worker), digest(workerBytes) == workerDigest,
      let python = plan["python"] as? String, python.hasPrefix("/Library/Frameworks/Python.framework/Versions/") else { fail() }
let context = LAContext()
context.localizedCancelTitle = "取消唯讀復原"
var err: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { fail() }
let gate = DispatchSemaphore(value: 0)
var approved = false
context.evaluatePolicy(.deviceOwnerAuthentication,
    localizedReason: "復原原有 RAGFlow 唯讀查詢，只重啟既有第七個私網轉接器；其餘六個服務及資料不變。") { ok, _ in
    approved = ok; gate.signal()
}
if gate.wait(timeout: .now() + 120) != .success || !approved { context.invalidate(); fail() }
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
do { try child.run(); child.waitUntilExit(); context.invalidate(); exit(child.terminationStatus) }
catch { context.invalidate(); fail() }
