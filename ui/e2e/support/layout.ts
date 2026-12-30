// What is wrong with the layout of a page at the width of the window, found by the boxes of its
// elements and not by eye. `measureLayout` runs in the browser (`page.evaluate(measureLayout)`), so
// it uses nothing from outside its own body.

export interface LayoutFault {
  /**
   * `sideways`: a part of the page that is not a table, a row of tabs or code scrolls sideways.
   * `overlap`: two texts, controls or chips that do not hold each other share more than a hairline.
   * `cut`: a text is clipped where nothing scrolls, and no title says the whole of it.
   * `outside`: a control, or a part of it, is clipped where nothing scrolls.
   * `small`: a control with its label is under 24 by 24 px; a link in running text or in the cell of a table is exempt.
   * `squeezed`: a table has less than its header and two rows of height.
   * `endless`: a list is taller than the window, so it draws and loads every row it has (DataGrid.tsx).
   */
  kind: "sideways" | "overlap" | "cut" | "outside" | "small" | "squeezed" | "endless";
  what: string;
}

export function measureLayout(): LayoutFault[] {
  // These scroll sideways on purpose: a box around a table keeps its columns, a row of tabs its words, code its lines.
  const SCROLLS = ":not(.page):has(> table), .tabs, .subnav, .rail, .statusbar, pre, code";
  const CONTROL = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=tab], [role=switch], [role=checkbox]";
  const CHIP = ".tag, .chip, .pill, .flag, .badge-count";
  interface Rect {
    left: number;
    top: number;
    right: number;
    bottom: number;
  }
  interface Item {
    el: Element;
    control: boolean;
    rects: Rect[];
    layer: Element | null;
    name: string;
  }

  const faults: LayoutFault[] = [];
  const seen = new Set<string>();
  const report = (kind: LayoutFault["kind"], what: string) => {
    if (seen.has(`${kind} ${what}`)) return;
    seen.add(`${kind} ${what}`);
    faults.push({ kind, what });
  };
  const short = (text: string) => text.replace(/\s+/g, " ").trim().slice(0, 32);
  const nameOf = (el: Element) => {
    const label = short(el.textContent ?? "") || short(el.getAttribute("aria-label") ?? el.getAttribute("title") ?? "");
    const cls = typeof el.className === "string" && el.className ? `.${el.className.trim().split(/\s+/).join(".")}` : "";
    return `${el.tagName.toLowerCase()}${cls}${label ? ` "${label}"` : ""}`;
  };
  const scrolls = (value: string) => value === "auto" || value === "scroll";
  const clips = (value: string) => value === "hidden" || value === "clip";
  const within = (value: number, from: number, to: number) => Math.min(Math.max(value, from), to);
  const visible = (el: Element) => el.checkVisibility({ opacityProperty: true, visibilityProperty: true });

  /**
   * The part of a box that is drawn (what lies outside the nearest part that scrolls counts, since
   * a person can bring it in), and how much of it is lost where nothing scrolls.
   */
  const reach = (from: Element, box: Rect): { drawn: Rect; lostX: number; lostY: number } => {
    const rect = { left: box.left, top: box.top, right: box.right, bottom: box.bottom }; // a DOMRect does not spread
    const drawn = { ...rect };
    let [lostX, lostY] = [0, 0];
    let [movesX, movesY] = [false, false];
    for (let el: Element | null = from; el; el = el.parentElement) {
      const style = getComputedStyle(el);
      const root = el === document.documentElement;
      if (!root && style.display !== "inline" && style.display !== "contents") {
        const own = el.getBoundingClientRect();
        // Where it scrolls, the box can be brought in; where it clips, the rest is lost.
        if (scrolls(style.overflowX) || clips(style.overflowX)) {
          if (clips(style.overflowX)) lostX += Math.min(rect.right - rect.left, Math.max(0, own.left - rect.left) + Math.max(0, rect.right - own.right));
          [rect.left, rect.right] = [within(rect.left, own.left, own.right), within(rect.right, own.left, own.right)];
          movesX ||= scrolls(style.overflowX);
          if (!movesX) [drawn.left, drawn.right] = [rect.left, rect.right];
        }
        if (scrolls(style.overflowY) || clips(style.overflowY)) {
          if (clips(style.overflowY)) lostY += Math.min(rect.bottom - rect.top, Math.max(0, own.top - rect.top) + Math.max(0, rect.bottom - own.bottom));
          [rect.top, rect.bottom] = [within(rect.top, own.top, own.bottom), within(rect.bottom, own.top, own.bottom)];
          movesY ||= scrolls(style.overflowY);
          if (!movesY) [drawn.top, drawn.bottom] = [rect.top, rect.bottom];
        }
      }
      if (style.position === "fixed") break;
    }
    // The window itself: its document may scroll down, never sideways.
    lostX += Math.min(rect.right - rect.left, Math.max(0, -rect.left) + Math.max(0, rect.right - document.documentElement.clientWidth));
    return { drawn, lostX, lostY };
  };

  const some = (r: Rect) => r.right - r.left > 1 && r.bottom - r.top > 1;

  /** What an element is drawn on: the nearest part that scrolls or floats over the page. */
  const layerOf = (el: Element): Element | null => {
    for (let at: Element | null = el; at; at = at.parentElement) {
      const style = getComputedStyle(at);
      if (at !== el && (scrolls(style.overflowX) || scrolls(style.overflowY))) return at;
      if (style.position === "fixed" || style.position === "sticky") return at;
      if (style.position === "absolute" && (style.zIndex !== "auto" || at.matches(".badge-count, .badge-dot"))) return at;
    }
    return null;
  };

  // Sideways scroll.
  for (const el of document.querySelectorAll<HTMLElement>("html, body, body *")) {
    if (el.scrollWidth <= el.clientWidth + 1 || el.clientWidth === 0) continue;
    const style = getComputedStyle(el);
    const root = el === document.documentElement || el === document.body;
    if (!root && !scrolls(style.overflowX)) continue;
    if (el.closest(SCROLLS) || el.matches("input, textarea, select") || !visible(el)) continue;
    report("sideways", `${nameOf(el).replace(/ ".*$/, "")} by ${el.scrollWidth - el.clientWidth} px`);
  }
  for (const el of document.querySelectorAll<HTMLElement>(".grid-wrap")) {
    if (!visible(el) || !el.querySelector("tbody tr")) continue;
    if (el.clientHeight < 86) report("squeezed", `${nameOf(el).replace(/ ".*$/, "")} is ${el.clientHeight} px high`);
    if (el.clientHeight > window.innerHeight) report("endless", `${nameOf(el).replace(/ ".*$/, "")} is ${el.clientHeight} px high`);
  }

  const items: Item[] = [];
  for (const el of document.querySelectorAll<HTMLElement>(`body :is(${CONTROL}, ${CHIP})`)) {
    if (!visible(el)) continue;
    const box = el.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) continue; // for a screen reader alone, or a skip link at rest
    if (box.bottom <= 0 && el.matches(".skip-link")) continue;
    const control = el.matches(CONTROL);
    const inline = getComputedStyle(el).display === "inline";
    const { lostX, lostY } = reach(el.parentElement ?? el, box);
    // The nodes of a map lie under its buttons, and the map can be moved.
    if (!el.closest("svg")) items.push({ el, control, rects: (inline ? [...el.getClientRects()] : [box]).map((r) => reach(el.parentElement ?? el, r).drawn).filter(some), layer: layerOf(el), name: nameOf(el) });
    if (!control) continue;
    // A name in the cell of a table ends with the cell; enough of it is left to press.
    const enough = el.closest("td, th") !== null && lostY <= 2 && box.width - lostX >= 24;
    if ((lostX > 2 || lostY > 2) && !enough) report("outside", `${nameOf(el)} loses ${Math.round(lostX)} by ${Math.round(lostY)} px`);
    if (inline || (el.matches("a") && el.closest("td"))) continue; // WCAG 2.5.8 exempts a link in running text; in a cell the row is the room around it
    const label = (el as HTMLInputElement).labels?.[0]?.getBoundingClientRect();
    // A box around the control that only takes the tap (app.css, "Narrow screens").
    const around = getComputedStyle(el, "::before");
    const grown = around.position === "absolute" ? Math.max(0, -2 * parseFloat(around.top)) || 0 : 0;
    const wide = label ? Math.max(box.right, label.right) - Math.min(box.left, label.left) : box.width + grown;
    const tall = label ? Math.max(box.bottom, label.bottom) - Math.min(box.top, label.top) : box.height + grown;
    if (wide < 23.5 || tall < 23.5) report("small", `${nameOf(el)} is ${Math.round(wide)} by ${Math.round(tall)} px`);
  }

  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const el = node.parentElement;
    if (!el || !node.textContent?.trim() || el.closest("script, style, option, svg") || !visible(el)) continue;
    const box = el.getBoundingClientRect();
    if (box.width <= 1 && box.height <= 1) continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    const rects = [...range.getClientRects()].filter((r) => r.width > 1);
    if (rects.length === 0 || el.closest(".skip-link")) continue;
    const name = `${el.tagName.toLowerCase()}${typeof el.className === "string" && el.className ? `.${el.className.trim().split(/\s+/).join(".")}` : ""} "${short(node.textContent)}"`;
    // The box of a text is taller than its line, so a clipped line loses a few px of nothing above and below.
    const lost = Math.max(...rects.map((r) => [r, reach(el, r)] as const).map(([r, at]) => Math.max(at.lostX, at.lostY > r.height * 0.3 ? at.lostY : 0)));
    // A cell of a table keeps its text on one line: its column can be made wider and its row opens.
    if (lost > 3 && !el.closest("[title], [aria-label], td, th")) report("cut", `${name} by ${Math.round(lost)} px`);
    items.push({ el, control: false, rects: rects.map((r) => reach(el, r).drawn).filter(some), layer: layerOf(el), name });
  }

  for (const [i, a] of items.entries()) {
    for (const b of items.slice(i + 1)) {
      if (a.layer !== b.layer || a.el === b.el || a.el.contains(b.el) || b.el.contains(a.el)) continue;
      // A field drawn over its own label (a switch, a radio card) is one control.
      if (a.el.closest("label") && a.el.closest("label") === b.el.closest("label")) continue;
      for (const p of a.rects) {
        const hit = b.rects.find((q) => Math.min(p.right, q.right) - Math.max(p.left, q.left) > 2 && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > 4);
        if (!hit) continue;
        report("overlap", `${a.name} and ${b.name}`);
        break;
      }
    }
  }
  return faults;
}
