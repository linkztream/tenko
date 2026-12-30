import { useLocation } from "@solidjs/router";
import { createEffect, on } from "solid-js";

/**
 * For a row of links or tabs that scrolls sideways on a narrow screen (app.css, "Narrow screens"):
 * `ref={currentInView}` brings the chosen one into view when the row appears and when the address
 * changes. It moves the row alone, never the page; a row that fits does not move.
 */
export function currentInView(row: HTMLElement): void {
  const location = useLocation();
  createEffect(
    on(
      () => location.pathname,
      () => {
        const current = row.querySelector(".active, [aria-selected='true']")?.getBoundingClientRect();
        if (!current) return;
        const box = row.getBoundingClientRect();
        row.scrollLeft += current.left + current.width / 2 - (box.left + box.width / 2);
      },
    ),
  );
}
