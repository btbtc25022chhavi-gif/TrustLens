
function App() {
  return (
    <div className="min-h-screen bg-slate-950 text-white">
      <nav className="flex items-center justify-between border-b border-slate-800 px-8 py-5">
        <h1 className="text-2xl font-bold text-cyan-400">
          TrustLens
        </h1>

        <span className="text-sm text-slate-400">
          Your Digital Trust Assistant
        </span>
      </nav>

      <main className="mx-auto max-w-4xl px-6 py-20 text-center">
        <p className="mb-4 text-sm font-semibold uppercase tracking-widest text-cyan-400">
          AI-powered digital safety
        </p>

        <h2 className="mb-6 text-4xl font-bold md:text-5xl">
          Don't Trust Everything.
          <span className="block text-cyan-400">
            Verify with TrustLens.
          </span>
        </h2>

        <p className="mx-auto mb-10 max-w-2xl text-slate-400">
          Analyze suspicious URLs, job offers, messages and payment
          requests to identify potential digital scams.
        </p>

        <div className="mx-auto max-w-2xl rounded-2xl border border-slate-700 bg-slate-900 p-6">
          <label className="mb-3 block text-left font-medium">
            Enter a URL or suspicious message
          </label>

          <textarea
            placeholder="Paste a URL, job offer or message here..."
            className="min-h-32 w-full resize-y rounded-lg border border-slate-700 bg-slate-950 p-4 text-white outline-none focus:border-cyan-400"
          />

          <button
            type="button"
            className="mt-5 w-full rounded-lg bg-cyan-500 px-6 py-3 font-semibold text-slate-950 transition hover:bg-cyan-400"
          >
            Analyze with TrustLens
          </button>
        </div>

        <p className="mt-8 text-sm text-slate-500">
          Built to help you make safer digital decisions.
        </p>
      </main>
    </div>
  )
}

export default App
