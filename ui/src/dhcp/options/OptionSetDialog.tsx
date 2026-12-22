// The options of one owner in a dialog, for the owners without a page of their own: a shared
// network, a pool and the interface of a reservation. The words above the editor say who gets them.
import type { JSX } from "solid-js";
import { Dialog } from "../../components/Dialog";
import { t } from "../../i18n";
import { OptionSetEditor, type EditorSpace } from "./OptionSetEditor";
import "../dhcp.css";

export function OptionSetDialog(props: {
  /** The owner in its path form: `shared_network:<id>`, `pool:<range>`, `host:<interface>`. */
  owner: string;
  /** The owner in words, for the title. */
  name: string;
  space: EditorSpace;
  canWrite: boolean;
  children: JSX.Element;
  onClose: () => void;
}) {
  const title = () => t("dhcp.optset.title", { name: props.name });
  return (
    <Dialog label={title()} onClose={props.onClose} class="dialog wide dhcp-dialog" testid="dialog-options">
      <h2 class="dialog-title">{title()}</h2>
      <div class="dialog-body dhcp-form">
        {props.children}
        <OptionSetEditor owner={props.owner} label={title()} space={props.space} canWrite={props.canWrite} />
        <div class="dialog-actions">
          <button type="button" class="btn ghost" data-testid="form-cancel" onClick={() => props.onClose()}>
            {t("common.action.close")}
          </button>
        </div>
      </div>
    </Dialog>
  );
}
