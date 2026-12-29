// Non-operational, isolated legacy boot policy fixture. It NEVER registers a
// service, changes preferences, launches a real worker or reads credentials.
import Foundation
import ServiceManagement
import CryptoKit
import Security
import Darwin

func digest(_ data: Data) -> String { SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined() }
func classification(_ status: SMAppService.Status) -> String {
    switch status {
    case .enabled: return "enabled"
    case .requiresApproval: return "requiresApproval"
    case .notRegistered: return "notRegistered"
    case .notFound: return "notFound"
    @unknown default: return "unknown"
    }
}
func privateFile(_ path: URL) -> Bool {
    var st=stat()
    return path.resolvingSymlinksInPath().path==path.path && lstat(path.path,&st)==0 &&
        (st.st_mode & S_IFMT)==S_IFREG && st.st_uid==getuid() && (st.st_mode & 0o077)==0
}
let args=CommandLine.arguments
if args == [args[0],"--legacy-status"] {
    // Official read-only legacy permission observer; never changes status.
    let p=URL(fileURLWithPath:NSHomeDirectory()).appendingPathComponent("Library/LaunchAgents/tw.pokadot.ragflow.g254-reader.plist")
    print(classification(SMAppService.statusForLegacyPlist(at:p)))
    exit(0)
}
guard args.count == 7, args[1]=="--fixture-select",
      ProcessInfo.processInfo.environment["GITHUB_ACTIONS"]=="true",
      ProcessInfo.processInfo.environment["RUNNER_ENVIRONMENT"]=="github-hosted",
      ProcessInfo.processInfo.environment["RUNNER_OS"]=="macOS" else { exit(1) }
let plan=URL(fileURLWithPath:args[2]).standardizedFileURL
let expected=args[3]
let dir=plan.deletingLastPathComponent()
guard let temp=ProcessInfo.processInfo.environment["RUNNER_TEMP"],
      dir.deletingLastPathComponent().path==URL(fileURLWithPath:temp).resolvingSymlinksInPath().path,
      dir.lastPathComponent=="legacy-owner-fixture",
      dir.resolvingSymlinksInPath().path==dir.path,
      plan.path==args[2],privateFile(plan),privateFile(dir.appendingPathComponent("current.plist")),
      let bytes=try? Data(contentsOf:plan), bytes.count<=4096,digest(bytes)==expected,
      let value=try? JSONSerialization.jsonObject(with:bytes) as? [String:Any],
      Set(value.keys)==["approval","label","scope","interval_seconds","descriptor_sha","helper_sha","standing_policy"],
      value["approval"] as? String=="synthetic-fixture-only",
      value["label"] as? String=="org.ragflow.fixture.legacy-owner",
      value["scope"] as? String=="existing_curated22_and_readonly_fallback",
      value["interval_seconds"] as? Int==600,
      let ds=value["descriptor_sha"] as? String,let hs=value["helper_sha"] as? String,
      let ps=value["standing_policy"] as? String,ps.count==64,
      let actual=try? Data(contentsOf:dir.appendingPathComponent("current.plist")),digest(actual)==ds,
      let helper=try? Data(contentsOf:URL(fileURLWithPath:args[0])),digest(helper)==hs else {
    print("synthetic held: exact policy binding")
    exit(1)
}
// Actual signed executable validity; fixture status is synthetic by design.
// This output MUST NOT be used as real user approval.
var staticCode:SecStaticCode?
guard SecStaticCodeCreateWithPath(URL(fileURLWithPath:args[0]) as CFURL,SecCSFlags(rawValue:0),&staticCode)==errSecSuccess,
      let code=staticCode,
      SecStaticCodeCheckValidity(code,SecCSFlags(rawValue:kSecCSCheckAllArchitectures),nil)==errSecSuccess else {
    print("synthetic held: helper signature")
    exit(1)
}
if args[4] != "enabled" || args[5] != "current-owner-and-exclusive-lease" {
    print("synthetic held: OS permission or current owner")
    exit(0)
}
if args[6] != ps {
    print("synthetic readonlyFallback")
    exit(0)
}
print("synthetic curatedReady")
