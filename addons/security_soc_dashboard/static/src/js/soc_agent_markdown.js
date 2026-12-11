/** @odoo-module **/

/**
 * Tiny Markdown subset for SOC Agent answers: headings, bold, italics, inline code,
 * bullet/numbered lists, horizontal rules, paragraphs. The text is HTML-escaped FIRST,
 * and no links or images are ever produced: answers quote attacker-controlled log data.
 */

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function escapeHtml(text) {
    return String(text).replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

function inline(text) {
    const codes = [];
    let out = text.replace(/`([^`]+)`/g, (_m, code) => {
        codes.push(code);
        return `\u0000${codes.length - 1}\u0000`;
    });
    out = out
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/(^|[^*])\*([^*\s][^*]*)\*/g, "$1<em>$2</em>");
    return out.replace(/\u0000(\d+)\u0000/g, (_m, i) => `<code>${codes[Number(i)]}</code>`);
}

export function renderMarkdown(text) {
    const lines = escapeHtml(text || "").split(/\r?\n/);
    const html = [];
    let list = null; // "ul" | "ol"
    let paragraph = [];

    const flushParagraph = () => {
        if (paragraph.length) {
            html.push(`<p class="mb-2">${paragraph.map(inline).join("<br/>")}</p>`);
            paragraph = [];
        }
    };
    const closeList = () => {
        if (list) {
            html.push(`</${list}>`);
            list = null;
        }
    };

    for (const raw of lines) {
        const line = raw.trimEnd();
        const bullet = line.match(/^\s*[*-]\s+(.*)$/);
        const numbered = line.match(/^\s*\d+[.)]\s+(.*)$/);
        const heading = line.match(/^#{1,6}\s+(.*)$/);
        if (bullet || numbered) {
            flushParagraph();
            const kind = bullet ? "ul" : "ol";
            if (list !== kind) {
                closeList();
                html.push(`<${kind} class="mb-2 ps-3">`);
                list = kind;
            }
            html.push(`<li>${inline((bullet || numbered)[1])}</li>`);
        } else if (heading) {
            flushParagraph();
            closeList();
            html.push(`<h6 class="mt-2 mb-1 fw-bold">${inline(heading[1])}</h6>`);
        } else if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) {
            flushParagraph();
            closeList();
            html.push('<hr class="my-2"/>');
        } else if (!line.trim()) {
            flushParagraph();
            closeList();
        } else {
            closeList();
            paragraph.push(line);
        }
    }
    flushParagraph();
    closeList();
    return html.join("");
}
