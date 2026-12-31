defmodule RequestSealReplayInterop.MixProject do
  use Mix.Project
  def project do
    [
      app: :request_seal_replay_interop,
      version: "0.0.0",
      elixir: "~> 1.20.0",
      deps: [
        # Exact published conformance peer, matching the corpus and error vocabulary release.
        {:request_seal, "== 1.0.0"},
        {:postgrex, ">= 0.23.1 and < 0.24.0", override: true},
        {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false}
      ]
    ]
  end
  def application, do: [extra_applications: [:postgrex]]
end
