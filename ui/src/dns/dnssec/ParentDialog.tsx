// The question asked once more before the DS at the parent of a key rollover is confirmed, on the
// DNSSEC tab and on the job page: Tenko has not checked the parent, and what follows when the
// parent does not serve what the person confirms.
import { ConfirmDialog } from "../../components/Dialog";
import { t } from "../../i18n";

export function ParentDialog(props: { undo: boolean; busy: boolean; onConfirm: () => void; onClose: () => void }) {
  return (
    <ConfirmDialog
      testid="dialog-parent-ds"
      title={props.undo ? t("dns.dnssec.parent_ask_title_undo") : t("dns.dnssec.parent_ask_title")}
      body={<p>{props.undo ? t("dns.dnssec.parent_ask_body_undo") : t("dns.dnssec.parent_ask_body")}</p>}
      confirmLabel={props.undo ? t("dns.dnssec.parent_confirm_undo") : t("dns.dnssec.parent_confirm")}
      cancelLabel={t("common.action.cancel")}
      danger
      busy={props.busy}
      onConfirm={props.onConfirm}
      onClose={props.onClose}
    />
  );
}
