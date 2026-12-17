"use strict";
for (const group of document.querySelectorAll(".ranges")) {
    const spans = group.dataset.zero.split(",").filter(Boolean).map(pair => pair.split(":").map(BigInt));
    for (const range of group.querySelectorAll(".range")) {
        const lo = BigInt(range.dataset.start), hi = BigInt(range.dataset.end);
        const grid = range.querySelector(".bytes"), status = range.querySelector("output");
        const input = range.querySelector("input");
        let start = lo;
        function show(offset) {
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
            if (event.target.matches("button")) status.textContent = event.target.title;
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
