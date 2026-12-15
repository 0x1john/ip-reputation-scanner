'use strict';
// Author: Johnson Patel — SOC Threat Scanner / Company Threat Intel. © 2026 Johnson Patel.
// Company "Security Advisory" PDF – same layout as the Word template "Fortinet Security Advisory - October 2026.docx":
// Company logo (left) + "Protecting Information Data and Systems" (right), centred "Security Advisory" (Arial 22 bold),
// subtitle "<Vendor> Vulnerabilities – <Month Year>", one bordered table
// S.N | Product | Vulnerability | CVE(s) | CVSS | Severity | Attack Type | Recommended Action, then the reference link.
// Helvetica is used for Arial (same metrics; Arial itself cannot be redistributed in the repo).
const PDFDocument = require('pdfkit');
const path = require('path');

const LOGO = path.join(__dirname, 'assets', 'Company-logo.png');
const TAGLINE = path.join(__dirname, 'assets', 'Company-tagline.png');
const SIGNATURE = { name: 'Johnson Patel', role: 'Company SOC – Threat Intelligence' };
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
// column widths from the template (twips / 20 → points), table starts 27.25 pt left of the 0.5" margin
const COLS = [
  { h: 'S.N', w: 30, align: 'center' }, { h: 'Product', w: 111.55 }, { h: 'Vulnerability', w: 97.15 }, { h: 'CVE(s)', w: 84.65, size: 9 },
  { h: 'CVSS', w: 27.75, align: 'center', size: 9, hsize: 8.5, pad: 1 }, { h: 'Severity', w: 39.45, align: 'center', size: 9, hsize: 8.5, pad: 1 },
  { h: 'Attack Type', w: 73.35, align: 'center', size: 9, pad: 1.5 },
  { h: 'Recommended Action', w: 125.6 },
];
const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };

function period(rows, now = new Date()) {
  const ts = rows.map(r => r.published).filter(Boolean);
  const a = new Date(ts.length ? Math.min(...ts) : now), b = new Date(ts.length ? Math.max(...ts) : now);
  const my = d => `${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  return my(a) === my(b) ? my(b) : a.getUTCFullYear() === b.getUTCFullYear() ? `${MONTHS[a.getUTCMonth()]} – ${my(b)}` : `${my(a)} – ${my(b)}`;
}
/** Title, subtitle, file name and reference links for a set of advisories (single vendor → "<Vendor> Vulnerabilities"). */
function describe(rows, publishers = {}, opts = {}) {
  const vendors = [...new Set(rows.map(r => r.vendor))];
  const pubs = [...new Set(rows.map(r => r.publisher))];
  const minSev = Math.min(...rows.map(r => SEV_RANK[r.severity] ?? 0));
  const sevWord = minSev >= 4 ? 'Critical' : minSev >= 3 ? 'Critical & High' : 'Security';
  const lead = opts.label || (opts.vendor ? opts.vendor : opts.au ? `Australia – ${sevWord}` : vendors.length === 1 ? vendors[0] : sevWord);
  const when = period(rows);
  return {
    title: 'Security Advisory',
    subtitle: `${lead} Vulnerabilities – ${when}`,
    file: `${(opts.label || opts.vendor || (opts.au ? `Australia ${sevWord.replace(' & ', ' and ')}` : vendors.length === 1 ? vendors[0] : sevWord.replace(' & ', ' and '))).replace(/[\\/:*?"<>|]/g, '')} Security Advisory - ${when}.pdf`,
    links: pubs.map(p => publishers[p]).filter(Boolean),
  };
}
const cveText = cves => cves.length > 8 ? `${cves.slice(0, 8).join(', ')} (+${cves.length - 8} more)` : cves.join(', ');
const rowCells = (r, i) => [`${i + 1}.`, r.product || r.vendor || '—', r.vulnerability || r.title || '—', cveText(r.cves || []) || r.ref || '—',
  r.cvss != null ? String(r.cvss) : '—', r.severity || '—', r.attack || '—', r.action || '—'];

/** rows: normalised advisories (advisory.js) → Promise<Buffer> */
function advisoryPdf(rows, meta) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: 'LETTER', margins: { top: 36, bottom: 36, left: 36, right: 36 }, bufferPages: true,
      info: { Title: `${meta.title} – ${meta.subtitle}`, Author: 'Johnson Patel – Company', Subject: meta.subtitle, Creator: 'Company SOC Threat Intel – Johnson Patel' } });
    const chunks = [];
    doc.on('data', c => chunks.push(c)); doc.on('end', () => resolve(Buffer.concat(chunks))); doc.on('error', reject);
    const pageW = doc.page.width, bottom = doc.page.height - 36;
    const X0 = 36 - 27.25, PADX = 2.5, PADY = 4.5;

    // header – logo + tagline exactly as in the template
    doc.image(LOGO, 36, 36, { width: 173 });
    doc.image(TAGLINE, 36 + 382.25, 36 + 7.8, { width: 143.1 });
    let y = 36 + 60.4 + 12;
    doc.font('Helvetica-Bold').fontSize(22).fillColor('#000').text(meta.title, 36, y, { width: pageW - 72, align: 'center' });
    y = doc.y + 4;
    doc.font('Helvetica').fontSize(12).text(meta.subtitle, 36, y, { width: pageW - 72, align: 'center' });
    y = doc.y + 14;

    const height = (cells, bold) => Math.max(...cells.map((t, i) => {
      doc.font(bold ? 'Helvetica-Bold' : 'Helvetica').fontSize(bold ? (COLS[i].hsize || 10) : (COLS[i].size || 9.5));
      return doc.heightOfString(String(t), { width: COLS[i].w - 2 * (COLS[i].pad ?? PADX) });
    })) + 2 * PADY;
    const drawRow = (cells, bold) => {
      const h = height(cells, bold);
      let x = X0;
      cells.forEach((t, i) => {
        const c = COLS[i];
        doc.lineWidth(0.5).strokeColor('#000').rect(x, y, c.w, h).stroke();
        const px = c.pad ?? PADX;
        doc.font(bold ? 'Helvetica-Bold' : 'Helvetica').fontSize(bold ? (c.hsize || 10) : (c.size || 9.5)).fillColor('#000')
          .text(String(t), x + px, y + PADY, { width: c.w - 2 * px, align: c.align || 'left', lineGap: 0.5 });
        x += c.w;
      });
      y += h;
    };
    const header = COLS.map(c => c.h);
    drawRow(header, true);
    rows.forEach((r, i) => {
      const cells = rowCells(r, i);
      if (y + height(cells, false) > bottom) { doc.addPage(); y = 36; drawRow(header, true); }
      drawRow(cells, false);
    });

    // reference link(s)
    y += 16;
    if (y > bottom - 30) { doc.addPage(); y = 36; }
    const links = meta.links.length ? meta.links : [{ name: 'Vendor Advisory', url: 'https://www.cve.org/' }];
    doc.font('Helvetica').fontSize(12).fillColor('#000')
      .text(`Please find the attached link${links.length > 1 ? 's' : ''} for your reference: `, X0, y, { continued: true, width: pageW - 2 * X0 });
    links.forEach((l, i) => {
      doc.fillColor('#0563C1').text(l.name, { link: l.url, underline: true, continued: i < links.length - 1 });
      if (i < links.length - 1) doc.fillColor('#000').text(', ', { link: null, underline: false, continued: true });
    });
    // signature + page footer on every page
    y = doc.y + 18;
    if (y > bottom - 40) { doc.addPage(); y = 36; }
    doc.font('Helvetica').fontSize(11).fillColor('#000').text('Regards,', X0, y, { link: null, underline: false });
    doc.font('Helvetica-Bold').text(SIGNATURE.name, X0, doc.y + 2);
    doc.font('Helvetica').fillColor('#444').text(SIGNATURE.role, X0, doc.y + 1);
    const range = doc.bufferedPageRange();
    for (let p = range.start; p < range.start + range.count; p++) {
      doc.switchToPage(p);
      const mb = doc.page.margins.bottom; doc.page.margins.bottom = 0;
      const fy = doc.page.height - 24;
      doc.font('Helvetica').fontSize(8).fillColor('#6b7280')
        .text(`Prepared by ${SIGNATURE.name} · ${SIGNATURE.role}`, 36, fy, { width: pageW - 72, align: 'left', lineBreak: false })
        .text(`Page ${p - range.start + 1} of ${range.count}`, 36, fy, { width: pageW - 72, align: 'right', lineBreak: false });
      doc.page.margins.bottom = mb;
    }
    doc.end();
  });
}

/** E-mail body in the same template (HTML table), for the message that carries the PDF. */
function advisoryHtml(rows, meta, logoCid) {
  const e = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const td = (t, al = 'left', b = false) => `<td style="border:1px solid #000;padding:5px 4px;font:${b ? 'bold ' : ''}13px Arial,Helvetica,sans-serif;text-align:${al};vertical-align:top">${e(t)}</td>`;
  const al = COLS.map(c => c.align || 'left');
  return `<div style="font-family:Arial,Helvetica,sans-serif;color:#000;max-width:900px">
  <table style="width:100%;border:0"><tr><td>${logoCid ? `<img src="cid:${logoCid}" width="220" alt="Company">` : '<b style="font-size:24px;color:#1f3f77">Company</b>'}</td>
  <td style="text-align:right;color:#4ea72e;font:italic bold 18px Calibri,Arial,sans-serif">Protecting Information<br>Data and Systems</td></tr></table>
  <div style="text-align:center;font:bold 29px Arial,Helvetica,sans-serif;margin:10px 0 4px">${e(meta.title)}</div>
  <div style="text-align:center;font:16px Arial,Helvetica,sans-serif;margin-bottom:14px">${e(meta.subtitle)}</div>
  <table style="border-collapse:collapse;width:100%"><tr>${COLS.map((c, i) => td(c.h, al[i], true)).join('')}</tr>
  ${rows.map((r, i) => `<tr>${rowCells(r, i).map((t, j) => td(t, al[j])).join('')}</tr>`).join('\n')}</table>
  <p style="font:16px Arial,Helvetica,sans-serif;margin-top:18px">Please find the attached link${meta.links.length > 1 ? 's' : ''} for your reference:
  ${meta.links.map(l => `<a href="${e(l.url)}">${e(l.name)}</a>`).join(', ')}</p>
  <p style="font:15px Arial,Helvetica,sans-serif;margin:22px 0 0">Regards,<br><b>${e(SIGNATURE.name)}</b><br><span style="color:#4b5563">${e(SIGNATURE.role)}</span></p>
  <p style="color:#6b7280;font-size:12px">The same advisory is attached as a PDF.</p></div>`;
}

module.exports = { advisoryPdf, advisoryHtml, describe, LOGO, SIGNATURE };
