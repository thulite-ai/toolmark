"use strict";
for (const group of document.querySelectorAll(".ranges")) {
    const symbol = group.closest(".sym-card");
    const writes = group.dataset.writes.split(",").filter(Boolean).map(item => {
        const [id, lo, hi, zero] = item.split(":");
        return { row: document.getElementById(symbol.id + "i" + id), lo: BigInt(lo), hi: BigInt(hi), zero: zero === "1" };
    });
    function resetSelection() {
        for (const row of symbol.querySelectorAll(".byte-site")) row.classList.remove("byte-site");
        for (const cell of symbol.querySelectorAll('.bytes [aria-pressed="true"]')) cell.removeAttribute("aria-pressed");
        for (const output of symbol.querySelectorAll(".range output")) output.textContent = "Select a byte to see its status and recorded stores.";
    }
    const spans = group.dataset.zero.split(",").filter(Boolean).map(pair => pair.split(":").map(BigInt));
    for (const range of group.querySelectorAll(".range")) {
        const lo = BigInt(range.dataset.start), hi = BigInt(range.dataset.end);
        const grid = range.querySelector(".bytes"), status = range.querySelector("output");
        const input = range.querySelector("input");
        let start = lo;
        function show(offset) {
            resetSelection();
            start = offset < lo ? lo : offset >= hi ? start : offset;
            input.value = String(start);
            grid.replaceChildren();
            let index = 0;
            for (let i = start; i < start + 64n && i < hi; i++) {
                while (index < spans.length && spans[index][1] <= i) index++;
                const zero = index < spans.length && spans[index][0] <= i;
                const cell = document.createElement("button");
                cell.type = "button";
                cell.dataset.offset = String(i);
                cell.textContent = String(i);
                cell.title = "Offset " + i + (zero ? " · proven zero" : " · unproven");
                cell.className = zero ? "zero" : "miss";
                grid.append(cell);
            }
            status.textContent = "Showing offsets from " + start;
        }
        if (input) {
            range.querySelector(".prev").onclick = () => show(start - 64n);
            range.querySelector(".next").onclick = () => show(start + 64n);
            input.onchange = () => show(/^-?\d{1,20}$/.test(input.value) ? BigInt(input.value) : start);
        }
        grid.onclick = event => {
            const cell = event.target.closest("button[data-offset]");
            if (!cell) return;
            resetSelection();
            cell.setAttribute("aria-pressed", "true");
            const byte = BigInt(cell.dataset.offset);
            const sites = writes.filter(w => w.row && w.lo <= byte && byte < w.hi);
            status.textContent = cell.title + " · ";
            if (!sites.length) {
                status.append("No recorded store with an exact interval for this target.");
                return;
            }
            const linear = group.dataset.linear === "1";
            status.append(linear ? "Last recorded store first" : "Recorded sites across paths. No unique last write assumed.");
            for (const site of sites.reverse()) {
                const link = document.createElement("a");
                link.href = "#" + site.row.id;
                link.textContent = (site.zero ? "Zero store" : "Overwrite") + " [" + site.lo + ", " + site.hi + ") · " +
                    site.row.cells[0].textContent + " · " + site.row.querySelector("code").textContent;
                site.row.classList.add("byte-site");
                status.append(link);
            }
        };
    }
}
for (const link of document.querySelectorAll(".source")) {
    link.onclick = () => {
        for (const other of link.closest("table").querySelectorAll(".source")) {
            other.closest("tr").classList.toggle("related", other.textContent === link.textContent);
        }
    };
}
function openTarget(hash) {
    if (!hash || hash.length < 2) return;
    const target = document.getElementById(hash.slice(1));
    if (!target) return;
    if (target.tagName === "DETAILS") target.open = true;
    const parentDetails = target.closest("details");
    if (parentDetails) parentDetails.open = true;
}
window.addEventListener("hashchange", () => openTarget(location.hash));
for (const anchor of document.querySelectorAll('a[href^="#"]')) {
    anchor.addEventListener("click", () => openTarget(anchor.getAttribute("href")));
}
openTarget(location.hash);
