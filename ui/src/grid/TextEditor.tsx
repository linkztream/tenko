// An inline text editor for a grid cell (design.css `.cell-input`, `.cell-hint`): Enter
// commits, Esc cancels, and a one-line hint below says what the change does ("Updates the
// DNS name as a job"). The edit commits as it is typed: small edits preview inline.
import { createSignal, onMount, Show } from "solid-js";
import { outcomeUnknown } from "../api/client";
import { errorMessage } from "../api/problem";
import { toast } from "../components/toast";
import { t } from "../i18n";
import { isMoveKey } from "./focus";

export function TextEditor(props: {
  value: string;
  /** Accessible name of the field. */
  label: string;
  hint?: string;
  /**
   * Saves the text, also one typed as it was; a rejected promise is told in a toast, and in the
   * editor, which then stays open, while its field has the focus.
   */
  commit: (value: string) => Promise<void>;
  close: () => void;
  /** Checks the value before saving; returns a message when it is not acceptable. */
  validate?: (value: string) => string | null;
}) {
  let input!: HTMLInputElement;
  /** What the person typed; null while the field is as it opened. */
  const [typed, setTyped] = createSignal<string | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  onMount(() => {
    input.focus();
    input.select();
  });

  const save = async () => {
    if (busy()) return;
    const next = typed()?.trim();
    if (next === undefined) {
      props.close();
      return;
    }
    const problem = props.validate?.(next) ?? null;
    if (problem) {
      setError(problem);
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await props.commit(next);
      props.close();
    } catch (err) {
      const message = errorMessage(err);
      // The field can be out of view, or gone with its page.
      toast({ kind: "bad", title: t(outcomeUnknown(err) ? "grid.save_unknown" : "grid.not_saved", { label: props.label }), body: `${next || "–"}: ${message}` });
      if (document.activeElement !== input) {
        props.close();
        return;
      }
      setError(message);
      setBusy(false);
    }
  };

  return (
    <>
      <input
        ref={input}
        class="cell-input"
        value={typed() ?? props.value}
        aria-label={props.label}
        aria-invalid={error() ? "true" : undefined}
        aria-describedby={busy() ? undefined : "cell-hint"}
        aria-busy={busy() ? "true" : undefined}
        readOnly={busy()}
        spellcheck={false}
        data-testid="cell-editor"
        onInput={(e) => {
          setTyped(e.currentTarget.value);
          setError(null);
        }}
        onKeyDown={(e) => {
          // While it saves, the arrows and the like are for the grid; letters stay with the field.
          if (!(busy() && isMoveKey(e.key) && e.key.length > 1)) e.stopPropagation();
          if (e.key === "Enter") {
            e.preventDefault();
            void save();
          } else if (e.key === "Escape") {
            e.preventDefault();
            if (!busy()) props.close();
          }
        }}
        onBlur={() => {
          // The field of a window in the background is still the active element.
          if (!busy() && document.activeElement !== input) props.close();
        }}
      />
      <Show when={error() ?? (busy() ? undefined : props.hint)}>
        {(text) => (
          <span id="cell-hint" class="cell-hint" role={error() ? "alert" : undefined}>
            {text()}
          </span>
        )}
      </Show>
      <Show when={busy()}>
        <span class="cell-hint" role="status">
          {t("grid.saving")}
        </span>
      </Show>
    </>
  );
}
