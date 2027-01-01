# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyDirectoryTest do
    use ExUnit.Case, async: true
    @moduletag :owned_integrations
    @moduletag :tmp_dir

    alias RequestSeal.AshHooks.Custody.Keyring.Directory

    setup %{tmp_dir: dir} do
      on_exit(fn -> File.rm_rf!(dir) end)
    end

    test "each call reads the current and historical keys from the directory", %{tmp_dir: dir} do
      first = write_key(dir, "first_1")
      current(dir, "first_1")
      assert {:ok, "first_1", ^first} = current_digest(dir)
      assert {:ok, ^first} = key_digest(dir, "first_1")

      next = write_key(dir, "Next.2-1")
      current(dir, "Next.2-1\n")
      assert {:ok, "Next.2-1", ^next} = current_digest(dir)
      assert {:ok, ^first} = key_digest(dir, "first_1")
      File.rm!(Path.join(dir, "first_1"))
      assert {:error, :unavailable} = key_digest(dir, "first_1")
    end

    test "missing directories, missing or non-file current, and dangling current IDs fail closed",
         %{
           tmp_dir: dir
         } do
      assert_unavailable(Path.join(dir, "missing"))
      write_key(dir, "first")
      assert_unavailable(dir)
      File.mkdir!(Path.join(dir, "current"))
      assert_unavailable(dir)
      File.rmdir!(Path.join(dir, "current"))
      current(dir, "absent")
      assert_unavailable(dir)
    end

    test "bad IDs, invalid key size, and unexpected entries invalidate the whole ring", %{
      tmp_dir: dir
    } do
      write_key(dir, "first")

      for invalid <- [
            "current",
            "../first",
            "",
            " first",
            "first\n\n",
            String.duplicate("a", 129)
          ] do
        current(dir, invalid)
        assert_unavailable(dir)
      end

      current(dir, "first")

      for entry <- ["wrong size", "another"] do
        file = Path.join(dir, entry)
        File.write!(file, :crypto.strong_rand_bytes(31))
        assert_unavailable(dir)
        File.rm!(file)
      end

      File.mkdir!(Path.join(dir, "unexpected"))
      assert_unavailable(dir)
    end

    test "an entry with an undecodable filename invalidates the ring", %{tmp_dir: dir} do
      write_key(dir, "first")
      current(dir, "first")
      assert :ok = :file.write_file(dir <> "/" <> <<255>>, :crypto.strong_rand_bytes(32))
      assert_unavailable(dir)
    end

    test "an in-directory link reads its sibling file", %{tmp_dir: dir} do
      digest = write_key(dir, "key-file")
      File.ln_s!("key-file", Path.join(dir, "key"))
      current(dir, "key")
      assert {:ok, "key", ^digest} = current_digest(dir)
    end

    test "a symlink escaping the directory fails closed", %{tmp_dir: parent} do
      dir = Path.join(parent, "ring")
      File.mkdir!(dir)
      write_key(dir, "first")
      write_key(parent, "outside")
      current(dir, "first")
      File.ln_s!("../outside", Path.join(dir, "second"))
      assert_unavailable(dir)
    end

    @first_generation "..2026_12_02_01_02_03.100000000"
    @next_generation "..2026_12_02_01_02_04.200000000"

    for refresh <- [
          :second_generation,
          :temporary_pointer,
          :missing_new_link,
          :dangling_old_link
        ] do
      test "a projected volume reads its active generation during #{refresh}", %{tmp_dir: dir} do
        {_, old_digest} = project(dir)
        {expected_id, expected_digest} = refresh_projection(dir, old_digest, unquote(refresh))

        assert {:ok, ^expected_id, ^expected_digest} = current_digest(dir)
        assert {:ok, ^expected_digest} = key_digest(dir, expected_id)
      end
    end

    # Both sides read or write 512 files between messages. A loaded host can need
    # many seconds for that, so the wait only detects a lost message.
    @handshake_timeout 50_000

    test "a projected volume stays readable while the old generation is retired", %{
      tmp_dir: dir
    } do
      rounds = 64
      reader = self()
      pointer = Path.join(dir, "..data")
      temporary = Path.join(dir, "..data_tmp")

      # The reader validates every file, giving retirement time to overlap the read.
      ids = ["first", "retiring" | Enum.map(1..510, &"key-#{&1}")]

      keys =
        for id <- ids, into: %{} do
          {id, :crypto.strong_rand_bytes(32)}
        end

      old = write_generation(dir, @first_generation, keys)
      File.ln_s!(@first_generation, pointer)

      for name <- ["current" | ids] do
        File.ln_s!("..data/" <> name, Path.join(dir, name))
      end

      expected_current = :crypto.hash(:sha256, Map.fetch!(keys, "first"))
      expected_retiring = :crypto.hash(:sha256, Map.fetch!(keys, "retiring"))

      writer =
        Task.async(fn ->
          Enum.reduce(1..rounds, old, fn round, previous ->
            generation = "..2026_12_02_01_02_04.#{round}"
            next = write_generation(dir, generation, keys)
            File.ln_s!(generation, temporary)
            send(reader, {:projection_staged, round})
            assert_receive {:swap_projection, ^reader, ^round}, @handshake_timeout

            File.rename!(temporary, pointer)

            # Retire against the reader's directory order so deletion meets the
            # read instead of trailing it.
            previous
            |> File.ls!()
            |> Enum.reverse()
            |> Enum.each(&File.rm!(Path.join(previous, &1)))

            File.rmdir!(previous)
            send(reader, {:projection_retired, round})
            next
          end)

          :ok
        end)

      for round <- 1..rounds do
        assert_receive {:projection_staged, ^round}, @handshake_timeout
        send(writer.pid, {:swap_projection, reader, round})

        assert {:ok, "first", ^expected_current} = current_digest(dir)
        assert {:ok, ^expected_retiring} = key_digest(dir, "retiring")

        assert_receive {:projection_retired, ^round}, @handshake_timeout
      end

      assert :ok = Task.await(writer, @handshake_timeout)
    end

    test "a defect inside the active projected generation invalidates the ring", %{
      tmp_dir: dir
    } do
      {backing, digest} = project(dir)
      assert {:ok, "first", ^digest} = current_digest(dir)

      File.write!(Path.join(backing, "broken"), :crypto.strong_rand_bytes(31))
      assert_unavailable(dir)
      File.rm!(Path.join(backing, "broken"))

      write_key(dir, "outside")
      File.ln_s!("../outside", Path.join(backing, "escaping"))
      assert_unavailable(dir)
    end

    defp refresh_projection(dir, old_digest, refresh) do
      case refresh do
        :second_generation ->
          write_next_generation(dir)
          {"first", old_digest}

        :temporary_pointer ->
          write_next_generation(dir)
          File.ln_s!(@next_generation, Path.join(dir, "..data_tmp"))
          {"first", old_digest}

        :missing_new_link ->
          new_digest = write_next_generation(dir)
          File.ln_s!(@next_generation, Path.join(dir, "..data_tmp"))
          File.rename!(Path.join(dir, "..data_tmp"), Path.join(dir, "..data"))
          File.rm_rf!(Path.join(dir, @first_generation))
          File.rm!(Path.join(dir, "first"))
          {"next", new_digest}

        :dangling_old_link ->
          File.ln_s!("..data/retired", Path.join(dir, "retired"))
          {"first", old_digest}
      end
    end

    defp project(dir) do
      backing = Path.join(dir, @first_generation)
      File.mkdir!(backing)
      digest = write_key(backing, "first")
      current(backing, "first")
      File.ln_s!(@first_generation, Path.join(dir, "..data"))
      File.ln_s!("..data/current", Path.join(dir, "current"))
      File.ln_s!("..data/first", Path.join(dir, "first"))
      {backing, digest}
    end

    defp write_next_generation(dir) do
      next = Path.join(dir, @next_generation)
      File.mkdir!(next)
      digest = write_key(next, "next")
      current(next, "next")
      digest
    end

    defp write_generation(dir, generation, keys) do
      backing = Path.join(dir, generation)
      File.mkdir!(backing)

      for {id, bytes} <- keys do
        File.write!(Path.join(backing, id), bytes)
      end

      current(backing, "first")
      backing
    end

    defp assert_unavailable(dir) do
      assert {:error, :unavailable} = current_digest(dir)
      assert {:error, :unavailable} = key_digest(dir, "first")
    end

    defp current_digest(dir) do
      case Directory.current_key(dir) do
        {:ok, id, key} -> {:ok, id, :crypto.hash(:sha256, key)}
        error -> error
      end
    end

    defp key_digest(dir, id) do
      case Directory.fetch_key(dir, id) do
        {:ok, key} -> {:ok, :crypto.hash(:sha256, key)}
        error -> error
      end
    end

    defp current(dir, value), do: File.write!(Path.join(dir, "current"), value)

    defp write_key(dir, id) do
      key = :crypto.strong_rand_bytes(32)
      File.write!(Path.join(dir, id), key)
      :crypto.hash(:sha256, key)
    end
  end
end
