import SwiftUI
import UIKit
import UniformTypeIdentifiers
import WebKit

/// Thin UIKit/WKWebView container rendering the Rust-authored `aiagent-app://` shell.
///
/// Preserves:
/// - Incremental Mobile DOM Patching (`window.aiagentApplyDomPatch`) without full WebView reloads
/// - Native `UITextInput` / `markedTextRange` Japanese IME composition inside WKWebView
/// - Composer focus, caret, selection, and timeline scroll position
/// - Interactive back swipe (`allowsBackForwardNavigationGestures = true`)
/// - Safe area insets forwarded to Rust CSS custom properties
/// - VoiceOver accessibility landmarks & labels
/// - `UIDocumentPickerViewController` native iOS file attachment picking -> 3-step chunked upload
/// - Strict rejection of privileged auth/reauth/observe actions from WebView JS
struct SpacesWebView: UIViewRepresentable {
    @ObservedObject var bridge: RustSessionBridge
    let safeAreaInsets: EdgeInsets
    let onRequestReauth: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(bridge: bridge, onRequestReauth: onRequestReauth)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        let contentController = WKUserContentController()
        contentController.add(context.coordinator, name: Coordinator.bridgeHandlerName)
        config.userContentController = contentController

        let schemeHandler = LocalSchemeHandler(
            renderHTML: { [weak bridge] in
                bridge?.renderShellHTML()
                    ?? "<!DOCTYPE html><html><body><p>Session unavailable.</p></body></html>"
            },
            renderCSS: { [weak bridge] in
                bridge?.renderShellCSS() ?? ""
            },
            renderJS: { [weak bridge] in
                bridge?.renderShellJS() ?? ""
            }
        )
        context.coordinator.schemeHandler = schemeHandler
        config.setURLSchemeHandler(schemeHandler, forURLScheme: LocalSchemeHandler.scheme)

        // Isolate storage to non-persistent data store so no web credentials persist outside Keychain.
        config.websiteDataStore = .nonPersistent()

        let webView = SpacesIMEWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = schemeHandler
        webView.allowsBackForwardNavigationGestures = true
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.isOpaque = false
        webView.backgroundColor = .clear

        // VoiceOver accessibility configuration: keep inner Rust-authored ARIA landmarks navigable.
        webView.isAccessibilityElement = false
        webView.accessibilityLabel = "AiAgent Spaces Workspace"
        webView.accessibilityHint = "Use the left vertical Space rail and channel drawer to navigate."

        context.coordinator.webView = webView
        context.coordinator.registerRevokeObserver()
        context.coordinator.lastOriginSwitchRevision = bridge.originSwitchRevision
        context.coordinator.lastRenderedRevision = bridge.shellRevision
        webView.load(URLRequest(url: LocalSchemeHandler.shellEntryURL))
        return webView
    }

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        // Break WKUserContentController -> Coordinator retain cycle cleanly.
        webView.configuration.userContentController.removeScriptMessageHandler(
            forName: Coordinator.bridgeHandlerName
        )
        webView.navigationDelegate = nil
        coordinator.unregisterRevokeObserver()
        coordinator.webView = nil
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        let top = Int(safeAreaInsets.top.rounded())
        let bottom = Int(safeAreaInsets.bottom.rounded())
        let left = Int(safeAreaInsets.leading.rounded())
        let right = Int(safeAreaInsets.trailing.rounded())

        if context.coordinator.lastInsets != (top, bottom, left, right) {
            context.coordinator.lastInsets = (top, bottom, left, right)
            bridge.updateSafeAreaInsets(top: top, bottom: bottom, left: left, right: right)
        }

        // Full skeleton reload ONLY on explicit backend origin switch.
        if context.coordinator.lastOriginSwitchRevision != bridge.originSwitchRevision {
            context.coordinator.lastOriginSwitchRevision = bridge.originSwitchRevision
            context.coordinator.lastRenderedRevision = bridge.shellRevision
            webView.load(URLRequest(url: LocalSchemeHandler.shellEntryURL))
            return
        }

        // Apply minimal incremental MobileDomPatch without reloading the WebView.
        // `#v8-composer` and `#v8-input` are never in MobileDomPatchRegion, and we also
        // defer while Japanese IME has an active markedText composition range.
        if let imeView = webView as? SpacesIMEWebView, imeView.hasActiveMarkedText {
            return
        }

        if context.coordinator.lastRenderedRevision != bridge.shellRevision {
            context.coordinator.lastRenderedRevision = bridge.shellRevision
            if let patchJSON = bridge.pollDomPatchJSON() {
                webView.evaluateJavaScript("window.aiagentApplyDomPatch(\(patchJSON));", completionHandler: nil)
            }
        }
    }

    @MainActor
    final class Coordinator: NSObject, WKScriptMessageHandler, UIDocumentPickerDelegate {
        static let bridgeHandlerName = "aiagentBridge"

        /// Privileged actions that are strictly forbidden from untrusted WebView JS.
        static let deniedPrivilegedActions: Set<String> = [
            "reauthorize_session",
            "authenticate_session",
            "enable_observe",
            "enable_observe_dev_override",
            "acknowledge_reauth",
            "login_succeeded",
            "verify_session_with_server",
            "login_with_token",
        ]

        /// Allowlisted UI actions permitted from WebView JS.
        static let allowedWebActions: Set<String> = [
            "select_space",
            "select_channel",
            "open_home",
            "workspace_hub_select_section",
            "workspace_hub_set_locale",
            "workspace_hub_dispatch",
            "toggle_channel_drawer",
            "set_channel_drawer",
            "set_theme",
            "update_draft",
            "submit_draft",
            "ime_composition_start",
            "ime_composition_end",
            "close_right_panel",
            "load_workspace",
            "fetch_messages",
            // F2-02: Thread Management
            "list_threads",
            "create_thread",
            "select_thread",
            "reply_in_thread",
            "return_to_parent_channel",
            "reload_thread_history",
            // F2-03: Note Management
            "set_note_scope",
            "list_notes",
            "create_note",
            "select_note",
            "update_note",
            "request_delete_note",
            "cancel_delete_note",
            "confirm_delete_note",
            // F2-04: Watch Management
            "list_watches",
            "create_watch",
            "pause_watch",
            "resume_watch",
            "delete_watch",
            // F2-05: Declarative Studio (CUI-T18 compliant: Tier 0/1 only, zero dynamic Guest WASM)
            "studio_refresh_state",
            "studio_generate",
            "studio_preview_draft",
            "studio_approve_release",
            "studio_release_action",
            "studio_rollback",
            "studio_enter_safe_start",
            "studio_recover_lkg",
            // R10-04: Customization Platform 2.0 real /v1/ui/v2/* product actions
            "enter_safe_mode_v2",
            "exit_safe_mode_v2",
            "studio_v2_generate",
            "studio_v2_patch",
            "studio_v2_approve",
            "studio_v2_activate",
            "studio_v2_rollback",
            "extension_v2_toggle",
            "extension_v2_revoke",
            "extension_v2_quarantine",
            "extension_v2_recover",
            "extension_v2_uninstall",
            "marketplace_v2_list",
            "marketplace_v2_search",
            "marketplace_v2_install",
            "marketplace_v2_publish",
            "release_v2_export",
            "release_v2_import",
            "release_v2_list",
            "release_v2_create",
            "kv_v2_list",
            "kv_v2_get",
            "kv_v2_put",
            "kv_v2_delete",
            "kv_v2_purge",
            "compose_v2_preview",
            "capability_v2_reconcile",
            "reference_v2_list",
            "sync_v2",
            "lkg_v2_promote",
            "capability_v2_execute",
            // R12: Confirmation, declarative form inputs, and idempotency receipts
            "confirm_capability_v2",
            "cancel_capability_confirm_v2",
            "set_declarative_form_input_v2",
            "fetch_capability_receipt_v2",
            // SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity
            "workspace_hub_select_section",
            "workspace_hub_set_locale",
            "workspace_hub_dispatch",
        ]

        weak var bridge: RustSessionBridge?
        let onRequestReauth: () -> Void
        var schemeHandler: LocalSchemeHandler?
        weak var webView: WKWebView?
        var lastRenderedRevision: UInt64 = 0
        var lastOriginSwitchRevision: UInt64 = 0
        var revokeObserver: NSObjectProtocol?
        var lastInsets: (Int, Int, Int, Int) = (-1, -1, -1, -1)
        var pendingPickerSnapshot: AttachmentOperationSnapshot?

        func registerRevokeObserver() {
            unregisterRevokeObserver()
            revokeObserver = NotificationCenter.default.addObserver(
                forName: Notification.Name("AiAgentRevokeObjectUrls"),
                object: nil,
                queue: nil
            ) { [weak self] note in
                let urls = (note.userInfo?["urls"] as? [String]) ?? []
                let overflowed = (note.userInfo?["overflowed"] as? Bool) ?? false
                URLCache.shared.removeAllCachedResponses()
                guard let webView = self?.webView else { return }
                if overflowed {
                    webView.evaluateJavaScript("window.aiagentRevokeAllObjectUrls && window.aiagentRevokeAllObjectUrls();", completionHandler: nil)
                } else if let data = try? JSONSerialization.data(withJSONObject: urls),
                          let json = String(data: data, encoding: .utf8) {
                    webView.evaluateJavaScript("window.aiagentRevokeObjectUrls && window.aiagentRevokeObjectUrls(\(json));", completionHandler: nil)
                }
            }
        }

        func unregisterRevokeObserver() {
            if let obs = revokeObserver {
                NotificationCenter.default.removeObserver(obs)
                revokeObserver = nil
            }
        }

        init(bridge: RustSessionBridge, onRequestReauth: @escaping () -> Void) {
            self.bridge = bridge
            self.onRequestReauth = onRequestReauth
        }

        func userContentController(
            _ userContentController: WKUserContentController,
            didReceive message: WKScriptMessage
        ) {
            guard message.name == Self.bridgeHandlerName,
                  let body = message.body as? String,
                  let data = body.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let actionType = obj["type"] as? String else {
                return
            }

            if actionType == "open_document_picker" {
                presentDocumentPicker()
                return
            }
            if actionType == "request_native_reauth" {
                onRequestReauth()
                return
            }

            let lower = actionType.lowercased()
            if Self.deniedPrivilegedActions.contains(lower) || !Self.allowedWebActions.contains(lower) {
                return
            }

            bridge?.dispatchJSONAsync(body)
        }

        private func presentDocumentPicker() {
            guard let presenter = topViewController() else { return }
            pendingPickerSnapshot = bridge?.captureAttachmentSnapshot()
            let picker = UIDocumentPickerViewController(
                forOpeningContentTypes: [.item, .plainText, .pdf, .image],
                asCopy: true
            )
            picker.allowsMultipleSelection = false
            picker.delegate = self
            presenter.present(picker, animated: true)
        }

        func documentPicker(
            _ controller: UIDocumentPickerViewController,
            didPickDocumentsAt urls: [URL]
        ) {
            let captured = pendingPickerSnapshot
            pendingPickerSnapshot = nil
            guard let url = urls.first else { return }
            bridge?.startChunkedAttachmentUpload(
                fileURL: url,
                preCapturedSnapshot: captured,
                cleanupSourceAfterStaging: true
            )
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            pendingPickerSnapshot = nil
        }

        private func topViewController() -> UIViewController? {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            let root = scenes.first(where: { $0.activationState == .foregroundActive })?
                .windows.first(where: { $0.isKeyWindow })?.rootViewController
            var current = root
            while let presented = current?.presentedViewController {
                current = presented
            }
            return current
        }
    }
}

/// WKWebView subclass that detects active `UITextInput` `markedTextRange` so SwiftUI
/// updates never clobber in-progress Japanese IME composition.
final class SpacesIMEWebView: WKWebView {
    var hasActiveMarkedText: Bool {
        if let responder = firstResponder(in: self) as? UITextInput {
            return responder.markedTextRange != nil
        }
        return false
    }

    private func firstResponder(in view: UIView) -> UIResponder? {
        if view.isFirstResponder {
            return view
        }
        for subview in view.subviews {
            if let found = firstResponder(in: subview) {
                return found
            }
        }
        return nil
    }
}
