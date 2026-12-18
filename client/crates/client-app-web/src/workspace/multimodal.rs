//! Multimodal Ingestion, Parse Job Lifecycle, Grounded Q&A & Task Handoff renderer.

use client_core::ProductWorkspaceState;
use client_view_model::markdown::HtmlEscaped;
use std::fmt::Write as _;

#[must_use]
pub fn render_multimodal_tab_html(ws: &ProductWorkspaceState) -> String {
    let status_html = ws
        .multimodal_status_summary
        .as_deref()
        .map(|s| {
            format!(
                "<p class=\"v8-hub-meta\" data-testid=\"multimodal-status-summary\">{}</p>",
                HtmlEscaped(s)
            )
        })
        .unwrap_or_default();

    let upload_html = "<div class=\"v8-panel\" id=\"v8-multimodal-upload-panel\">\
           <h3 class=\"v8-settings-card-title\">ファイルのアップロード・取り込み</h3>\
           <form id=\"v8-multimodal-upload-form\" class=\"v8-inline-form\">\
             <input id=\"v8-multimodal-file-input\" type=\"file\" aria-label=\"Upload multimodal file\" />\
             <button type=\"submit\" class=\"v8-btn\">アップロード・登録</button>\
           </form>\
         </div>";

    let art_html = if let Some(ref art) = ws.multimodal_artifact {
        let chunks = if art.preview_chunks.is_empty() {
            "<li class=\"v8-muted\">チャンク未抽出 — 「解析ジョブ作成」または「コンテキスト読込」を実行してください。</li>".to_owned()
        } else {
            art.preview_chunks
                .iter()
                .map(|c| format!("<li>{}</li>", HtmlEscaped(c)))
                .collect::<Vec<_>>()
                .join("")
        };
        let citations_html = if art.citations.is_empty() {
            String::new()
        } else {
            let items = art
                .citations
                .iter()
                .map(|c| format!("<li>{}</li>", HtmlEscaped(c)))
                .collect::<Vec<_>>()
                .join("");
            format!("<ul class=\"v8-list v8-mm-citations\">{items}</ul>")
        };
        let answer_html = art
            .last_answer
            .as_deref()
            .map(|a| {
                format!(
                    "<div class=\"v8-mm-answer\"><h4 class=\"v8-settings-card-title\">根拠付きの回答</h4><p>{}</p>{citations_html}</div>",
                    HtmlEscaped(a)
                )
            })
            .unwrap_or_default();
        format!(
            "<div class=\"v8-mm-artifact\" data-artifact-id=\"{aid}\">\
               <p><strong>{fname}</strong> ({mime}, {sz} B) — Status: {st} (Anchored: {anc}, Unverified: {unv})</p>\
               <div class=\"v8-toolbar\">\
                 <button type=\"button\" class=\"v8-btn\" data-ws-action=\"mm_create_job\" data-target-id=\"{aid}\">解析ジョブ作成</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ws-action=\"mm_load_context\" data-target-id=\"{aid}\">コンテキスト読込</button>\
                 <button type=\"button\" class=\"v8-btn\" data-ws-action=\"mm_handoff_task\" data-target-id=\"{aid}\">タスクへ引き継ぎ</button>\
                 <button type=\"button\" class=\"v8-btn v8-danger\" data-ws-confirm-kind=\"mm_revoke_artifact\" data-target-id=\"{aid}\" data-confirm-title=\"成果物失効の確認\" data-confirm-detail=\"成果物 {fname} を失効・削除しますか？\">失効 (Revoke)</button>\
               </div>\
               <ul class=\"v8-list\">{chunks}</ul>\
               <form id=\"v8-multimodal-ask-form\" data-artifact-id=\"{aid}\" class=\"v8-inline-form\">\
                 <input id=\"v8-multimodal-question\" type=\"text\" placeholder=\"このファイルについて質問する...\" required />\
                 <button type=\"submit\" class=\"v8-btn\">Grounded Q&amp;A 実行</button>\
               </form>\
               {answer_html}\
             </div>",
            aid = HtmlEscaped(&art.artifact_id),
            fname = HtmlEscaped(&art.filename),
            mime = HtmlEscaped(&art.mime_type),
            sz = art.size_bytes,
            st = HtmlEscaped(&art.parse_status),
            anc = art.anchored_count,
            unv = art.unverified_count,
        )
    } else {
        "<p class=\"v8-muted\">マルチモーダル成果物が選択されていません。上のフォームからファイルをアップロードするか、チャットから添付してください。</p>".to_owned()
    };

    let jobs_html = if ws.multimodal_jobs.is_empty() {
        String::new()
    } else {
        let mut rows = String::new();
        for j in &ws.multimodal_jobs {
            let _ = write!(
                rows,
                "<li data-mm-job-id=\"{jid}\"><strong>{jid}</strong> [{st}] — {sum}\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"mm_run_job\" data-target-id=\"{jid}\">実行 (Run)</button>\
                   <button type=\"button\" class=\"v8-btn\" data-ws-action=\"mm_cancel_job\" data-target-id=\"{jid}\">キャンセル</button>\
                 </li>",
                jid = HtmlEscaped(&j.job_id),
                st = HtmlEscaped(&j.status),
                sum = HtmlEscaped(&j.summary),
            );
        }
        format!(
            "<div class=\"v8-panel\"><h3 class=\"v8-settings-card-title\">解析ジョブ一覧</h3><ul class=\"v8-list\">{rows}</ul></div>"
        )
    };

    format!(
        "<section id=\"v8-multimodal-view\" class=\"v8-ws-card-stack\" aria-label=\"Multimodal Ingestion and Q&A\">\
           <div class=\"v8-settings-card\">\
             <div class=\"v8-settings-card-head\">\
               <div>\
                 <h3 class=\"v8-settings-card-title\">マルチモーダル</h3>\
                 <p class=\"v8-settings-card-desc\">PDF・画像・音声などのファイルを取り込み、解析や根拠付きQ&amp;Aを実行します。</p>\
               </div>\
               <div class=\"v8-settings-actions\">\
                 <button type=\"button\" class=\"v8-btn\" data-workspace-refresh=\"multimodal\">マルチモーダル能力を再読込</button>\
               </div>\
             </div>\
           </div>\
           {upload_html}\
           <div class=\"v8-settings-card\">\
             <h3 class=\"v8-settings-card-title\">選択中の成果物</h3>\
             {status_html}\
             {art_html}\
           </div>\
           {jobs_html}\
         </section>"
    )
}
