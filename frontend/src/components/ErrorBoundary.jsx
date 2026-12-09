import { Component } from 'react'
import { ErrorState } from './ui'

// Contains a failing page or panel so the application shell stays usable.
export default class ErrorBoundary extends Component {
  constructor(props) { super(props); this.state = { error: null } }
  static getDerivedStateFromError(error) { return { error } }
  componentDidUpdate(prev) { if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null }) }
  render() {
    if (!this.state.error) return this.props.children
    return (
      <ErrorState error={this.state.error} title={this.props.title || 'This view failed to render'}
        action={<button type="button" className="text-xs underline" onClick={() => this.setState({ error: null })}>Try again</button>} />
    )
  }
}
