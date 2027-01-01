defmodule RequestSealReciprocal.MixProject do
  use Mix.Project

  def project do
    [
      app: :request_seal_reciprocal,
      version: "0.0.0",
      elixir: "~> 1.20.0",
      deps: [
        {:request_seal, "== 2.0.1"},
        {:postgrex, ">= 0.23.1 and < 0.24.0"},
        {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false}
      ]
    ]
  end

  def application, do: [extra_applications: [:ssl, :public_key, :postgrex]]
end
