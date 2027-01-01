defmodule RequestSealReplayV2Interop.MixProject do
  use Mix.Project

  def project do
    [
      app: :request_seal_replay_v2_interop,
      version: "0.0.0",
      elixir: "~> 1.20.0",
      config_path: "../replay/config/config.exs",
      deps: [
        {:request_seal, "== 2.0.1"},
        {:postgrex, ">= 0.23.1 and < 0.24.0"},
        {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false}
      ]
    ]
  end

  def application, do: [extra_applications: [:postgrex]]
end
