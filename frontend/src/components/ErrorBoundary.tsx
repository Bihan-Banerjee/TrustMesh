import { Component } from "react";
import type { ErrorInfo, ReactNode } from "react";

interface Props {
  children: ReactNode;
}
interface State {
  error: Error | null;
}

// Keeps a single failing view from blanking the entire app, and shows a readable
// message instead of a white screen.
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // eslint-disable-next-line no-console
    console.error("TrustMesh UI error:", error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="center" style={{ flexDirection: "column", gap: 12, padding: 24 }}>
          <div style={{ fontSize: 18, fontWeight: 600 }}>Something went wrong rendering this view.</div>
          <div className="muted mono" style={{ fontSize: 12, maxWidth: 560, textAlign: "center" }}>
            {this.state.error.message}
          </div>
          <button className="btn btn-ghost" onClick={() => this.setState({ error: null })}>
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
