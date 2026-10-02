import type { ReactNode } from "react";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";

// A consistent placeholder for "nothing to show here" states, so empty data
// reads as an intentional result rather than a broken view.
export function EmptyState({
  icon = "shieldCheck",
  title,
  message,
  action,
}: {
  icon?: IconName;
  title: string;
  message?: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <span className="empty-ic" aria-hidden="true">
        <Icon name={icon} />
      </span>
      <div className="empty-title">{title}</div>
      {message && <p className="empty-msg">{message}</p>}
      {action}
    </div>
  );
}
