// Isolated, read-only ServiceManagement prototype. No registration, launch,
// credentials, approval reuse, or worker invocation, even when status is enabled.
import Foundation
import ServiceManagement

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
if args == [args[0], "--status"] {
    let status = SMAppService.agent(plistName: "tw.pokadot.ragflow.g254-reader.plist").status
    print(classify(status).rawValue)
    // Prototype is non-operational, irrespective of OS status.
    exit(0)
}
exit(1)
