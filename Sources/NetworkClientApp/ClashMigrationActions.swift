import Foundation
import NetworkImport
import NetworkPolicy

extension AppStore {
    /// One explicit confirmation, one repository transaction. Never merges or rotates manual endpoints.
    @MainActor
    func commitClashMigration(_ preview: ClashMigrationPreview, review: ClashMigrationReview,
                              profileName: String, dnsResolvers: [String], expectedBaseline: AppConfiguration) async -> Bool {
        guard !isReadOnly, !bulkCommitInFlight else { saveError = "工作区正在保存或处于只读状态。"; return false }
        // Check before planning and, independently, in commitBulk before any detached task/vault access.
        guard configuration == expectedBaseline else { saveError = "工作区在预览后发生了更改，请重新检查迁移内容。"; return false }
        do {
            let plan = try ClashMigrationParser.plan(preview: preview, review: review, profileName: profileName, dnsResolvers: dnsResolvers)
            var profile = plan.profile
            if managesSystemProxy, ClashMigrationParser.needsDefaultBlockAcknowledgement(preview: preview, review: review) {
                // The global default proxy overrides a scene's defaultAction. Preserve the confirmed
                // fallback as an explicit last rule in the production runtime.
                profile.rules.append(RoutingRule(name: "其他连接", priority: (profile.rules.last?.priority ?? 0) + 1,
                                                 match: RuleMatch(kind: .all, value: ""), action: .block))
            }
            var candidate = expectedBaseline
            candidate.proxies.append(contentsOf: plan.nodes)
            candidate.profiles.append(profile)
            if expectedBaseline.profiles.isEmpty { candidate.selectedProfileID = profile.id }
            // Existing selections and applied snapshots are untouched.
            guard await commitBulk(candidate, newSecrets: plan.secretValues(), expectedBaseline: expectedBaseline) else { return false }
            if expectedBaseline.profiles.isEmpty && managesSystemProxy {
                firstConnectionGuide = true
                section = .overview
            }
            showClashMigration = false
            notice = "已导入 \(profile.name) · \(profile.rules.count) 条规则、\(plan.nodes.count) 个新节点"
            return true
        } catch let error as ClashMigrationError {
            saveError = error.localizedDescription
            return false
        } catch {
            // Never forward source-bearing parser or policy messages through a migration failure.
            saveError = ClashMigrationIssue.policyConflict.message
            return false
        }
    }
}
