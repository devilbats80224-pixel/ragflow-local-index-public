// Isolated, read-only ServiceManagement prototype. No registration, launch,
// credentials, approval reuse, or worker invocation, even when status is enabled.
import Foundation
import ServiceManagement
import Security

enum Admission: String {
    case registered, awaitingApproval, notRegistered, unavailable
}
func classify(_ status: SMAppService.Status) -> Admission {
    switch status {
    case .enabled: return .registered
    case .requiresApproval: return .awaitingApproval
    case .notRegistered: return .notRegistered
    case .notFound: return .unavailable
    @unknown default: return .unavailable
    }
}
// A genuine signed-bundle check, scoped exclusively to the synthetic hosted
// fixture. It is not an authenticated user, approval receipt or production gate.
func exactFixtureBundle() -> Bool {
    guard ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] == "true",
          ProcessInfo.processInfo.environment["RUNNER_ENVIRONMENT"] == "github-hosted",
          ProcessInfo.processInfo.environment["RUNNER_OS"] == "macOS",
          Bundle.main.bundleIdentifier == "org.ragflow.fixture.managed-owner" else { return false }
    var code: SecStaticCode?
    let flags = SecCSFlags(rawValue: 0)
    guard SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, flags, &code) == errSecSuccess,
          let checked = code,
          SecStaticCodeCheckValidity(checked, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), nil) == errSecSuccess else { return false }
    return true
}
enum FixtureBoot: String { case held, readonlyFallback, curatedReady }
func fixtureBoot(_ status: Admission, exactBundle: Bool, owner: Bool, standingPolicy: Bool) -> FixtureBoot {
    // Synthetic test selection only. There is deliberately no worker, credential,
    // network, registration or service-control path after this result.
    guard status == .registered, exactBundle, owner else { return .held }
    return standingPolicy ? .curatedReady : .readonlyFallback
}

let args = CommandLine.arguments
if args == [args[0], "--self-test"] {
    // Only synthetic enum cases, not simulated user approval.
    guard classify(.enabled) == .registered,
          classify(.requiresApproval) == .awaitingApproval,
          classify(.notRegistered) == .notRegistered,
          classify(.notFound) == .unavailable else { exit(1) }
    print("ServiceManagement status classification passed (synthetic only)")
    exit(0)
}
if args.count == 3 && args[1] == "--fixture-boot" {
    guard exactFixtureBundle() else { print("synthetic held: exact bundle not admitted"); exit(1) }
    let outcome: FixtureBoot
    switch args[2] {
    case "enabled-current-owner-policy": outcome = fixtureBoot(.registered, exactBundle:true, owner:true, standingPolicy:true)
    case "enabled-current-owner-invalid-policy": outcome = fixtureBoot(.registered, exactBundle:true, owner:true, standingPolicy:false)
    case "enabled-invalid-owner": outcome = fixtureBoot(.registered, exactBundle:true, owner:false, standingPolicy:true)
    case "withdrawn": outcome = fixtureBoot(.notRegistered, exactBundle:true, owner:true, standingPolicy:true)
    case "awaiting": outcome = fixtureBoot(.awaitingApproval, exactBundle:true, owner:true, standingPolicy:true)
    default: exit(1)
    }
    print("synthetic "+outcome.rawValue)
    exit(0)
}
if args == [args[0], "--status"] {
    let status = SMAppService.agent(plistName: "tw.pokadot.ragflow.g254-reader.plist").status
    print(classify(status).rawValue)
    // Prototype is non-operational, irrespective of OS status.
    exit(0)
}
exit(1)
