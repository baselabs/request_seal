defmodule RequestSeal.AshIsolationTest do
  use ExUnit.Case, async: false

  test "framework references are confined to the guarded protocol implementation" do
    files = Path.wildcard(Path.join(__DIR__, "../lib/**/*.ex"))
    # Positive control: the instrument sees the guarded protocol we actually invoke.
    hits =
      Enum.filter(files, fn file ->
        {:ok, ast} = Code.string_to_quoted(File.read!(file))

        {_, references} =
          Macro.prewalk(ast, [], fn
            {:__aliases__, _, [:Ash | _]} = node, refs -> {node, [node | refs]}
            node, refs -> {node, refs}
          end)

        references != []
      end)

    assert Enum.any?(hits, &String.ends_with?(&1, "/ash/scope.ex"))

    # The ash_hooks custody extension is an Ash resource extension; each of its files
    # compiles only when both ash_hooks custody and Ash resources are loaded.
    guarded =
      quote do
        Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource)
      end

    for file <- hits, not String.contains?(file, "/lib/request_seal/ash/") do
      assert String.contains?(file, "/lib/request_seal/ash_hooks/custody"), file
      {:ok, {:if, _, [condition, _]}} = Code.string_to_quoted(File.read!(file))
      assert Macro.to_string(condition) == Macro.to_string(guarded), file
    end

    {xref, status} =
      RequestSeal.SystemCommand.run("mix", ["xref", "graph", "--format", "plain"],
        stderr_to_stdout: true,
        env: [{"MIX_ENV", "test"}]
      )

    assert status == 0, xref
    assert xref =~ "lib/request_seal/ash/scope.ex"
  end
end
