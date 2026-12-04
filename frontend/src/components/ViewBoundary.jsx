import React from 'react';

/**
 * Keeps one broken view from blanking the whole dashboard. If a view throws while rendering (for example because the API
 * returned an unexpected shape), the header, the session rack and the tab strip stay usable and the error is shown here.
 * Pass a changing `resetKey` (tab + session) so moving elsewhere clears the error.
 */
export default class ViewBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null, key: props.resetKey };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  static getDerivedStateFromProps(props, state) {
    if (props.resetKey !== state.key) return { error: null, key: props.resetKey };
    return null;
  }

  componentDidCatch(error) {
    // The message stays in the console for developers; nothing from the attacker's data is rendered unescaped.
    console.error('view crashed:', error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="flex min-h-0 flex-1 flex-col items-start justify-center gap-3 bg-deck-800 px-8 py-10">
        <p className="font-boardc text-2xl font-semibold text-hi">This view hit a problem.</p>
        <p className="max-w-lg text-[16px] leading-relaxed text-cloud-2">
          The data for it did not look the way the dashboard expected. The rest of the dashboard still works; pick another view or try again.
        </p>
        <button
          type="button"
          onClick={() => this.setState({ error: null })}
          className="rounded border border-deck-500 px-3 py-1.5 text-[15px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700"
        >
          Try again
        </button>
      </div>
    );
  }
}
