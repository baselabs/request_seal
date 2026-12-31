# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody.Custodian do
    @moduledoc """
    Implements `AshHooks.Custody` using the host's store resource and keyring.

        use RequestSeal.AshHooks.Custody.Custodian,
          store: MyApp.WebhookKeyCustody,
          keyring: MyApp.WebhookKeyring

    The generated module exports `reseal/2` and `reseal_tenant/2` for KEK rotation. Call
    mutations outside an enclosing transaction so their result reflects the
    committed store. A mutation whose commit result is lost returns
    `{:error, :indeterminate}`. Other backend and keyring failures return
    `{:error, :unavailable}`.
    """

    alias Ash.Changeset
    alias Ash.DataLayer
    alias RequestSeal.AshHooks.Custody.Keyring.Directory
    require Ash.Query

    # Only the PostgreSQL branches call this optional data layer.
    @compile {:no_warn_undefined, {AshPostgres.DataLayer.Info, :repo, 2}}

    @format_version 1
    @tag_size 16
    @nonce_size 12

    @doc false
    defmacro __using__(opts) do
      store = Keyword.fetch!(opts, :store)
      keyring = Keyword.fetch!(opts, :keyring)

      quote do
        @behaviour AshHooks.Custody

        @impl true
        def store(ref, material, tenant, kind) do
          unquote(__MODULE__).store(unquote(store), unquote(keyring), ref, material, tenant, kind)
        end

        @impl true
        def destroy(ref, tenant), do: unquote(__MODULE__).destroy(unquote(store), ref, tenant)

        @impl true
        def sign(ref, tenant, kind, input) do
          unquote(__MODULE__).operate(
            unquote(store),
            unquote(keyring),
            ref,
            tenant,
            kind,
            {:sign, input}
          )
        end

        @impl true
        def verify(ref, tenant, kind, input, signature) do
          unquote(__MODULE__).operate(
            unquote(store),
            unquote(keyring),
            ref,
            tenant,
            kind,
            {:verify, input, signature}
          )
        end

        @impl true
        def public_key(ref, tenant, kind) do
          unquote(__MODULE__).operate(
            unquote(store),
            unquote(keyring),
            ref,
            tenant,
            kind,
            :public_key
          )
        end

        @impl true
        def fingerprint(ref, tenant, kind) do
          unquote(__MODULE__).operate(
            unquote(store),
            unquote(keyring),
            ref,
            tenant,
            kind,
            :fingerprint
          )
        end

        @doc """
        Authenticates a live record and seals it with the current KEK when its ID differs.

        Returns `:ok`, `{:error, :unknown_ref}` for a missing, destroyed, or
        foreign reference, `{:error, :indeterminate}` when the result of
        committing the seal is lost, or `{:error, :unavailable}` for another
        backend, keyring, or authentication failure.
        """
        @spec reseal(AshHooks.Custody.ref(), AshHooks.Custody.tenant()) ::
                :ok | {:error, :unknown_ref | :unavailable | :indeterminate}
        def reseal(ref, tenant) do
          unquote(__MODULE__).reseal(unquote(store), unquote(keyring), ref, tenant)
        end

        @doc """
        Reseals up to `limit` live records for the tenant in reference order.

        The limit is 1 through 500. Each record commits separately. A closed error
        can follow earlier successful commits. Retry to resume with the old keys
        still available. `remaining: :none` means no older seals were visible in
        the final scan.
        """
        @spec reseal_tenant(AshHooks.Custody.tenant(), pos_integer()) ::
                {:ok, %{resealed: non_neg_integer(), remaining: :none | :some}}
                | {:error, :unavailable | :indeterminate}
        def reseal_tenant(tenant, limit) do
          unquote(__MODULE__).reseal_tenant(unquote(store), unquote(keyring), tenant, limit)
        end
      end
    end

    @doc false
    def store(store, keyring, ref, material, tenant, kind) do
      protect(fn ->
        case mutate(store, ref, tenant, fn ->
               with {:ok, row} <- reserve(store, ref, tenant) do
                 store_material(row, keyring, material, tenant, kind_code(kind))
               end
             end) do
          {:error, :tenant_mismatch} -> store_conflict(store, ref, tenant)
          result -> result
        end
      end)
    end

    # The ash_hooks store callback distinguishes a live reference from a
    # tombstone. Keep that result for global stores that expose the marker;
    # tenant-scoped stores must never cross the isolation boundary to read it.
    defp store_conflict(store, ref, tenant) do
      if attribute_tenant?(store) or tenant_setting(store) do
        {:error, :tenant_mismatch}
      else
        read_scoped(store, tenant, fn ->
          store
          |> by_ref(ref)
          |> Ash.Query.select([:destroyed_at])
          |> read_one(store, tenant)
        end)
        |> case do
          {:ok, %{destroyed_at: nil}} -> {:error, :ref_exists}
          {:ok, %{destroyed_at: _}} -> {:error, :ref_destroyed}
          _ -> {:error, :unavailable}
        end
      end
    end

    @doc false
    def destroy(store, ref, tenant) do
      protect(fn ->
        mutate(store, ref, tenant, fn ->
          with {:ok, row} <- reserve(store, ref, tenant) do
            tombstone(row)
          end
        end)
      end)
    end

    @doc false
    def reseal(store, keyring, ref, tenant) do
      protect(fn ->
        mutate(store, ref, tenant, fn ->
          with {:ok, row} <- read_active(store, ref, tenant, :for_update),
               {:ok, material} <- open(row, keyring),
               {:ok, id, kek} <- current_key(keyring) do
            if id == row.kek_id do
              :ok
            else
              write(row, tenant, :custody_seal, seal(row, material, id, kek))
            end
          end
        end)
      end)
    end

    @doc false
    def reseal_tenant(store, keyring, tenant, limit) do
      protect(fn ->
        with true <- is_integer(limit) and limit in 1..500 and valid_scope?(store, tenant),
             false <- DataLayer.in_transaction?(store),
             {:ok, id, _} <- current_key(keyring),
             {:ok, refs} <- older_refs(store, tenant, id, limit),
             {:ok, count} <- reseal_refs(refs, store, keyring, tenant, id),
             {:ok, ^id, _} <- current_key(keyring),
             {:ok, remaining} <- older_refs(store, tenant, id, 1) do
          {:ok, %{resealed: count, remaining: if(remaining == [], do: :none, else: :some)}}
        else
          {:error, _} = error -> error
          _ -> {:error, :unavailable}
        end
      end)
    end

    defp older_refs(store, tenant, id, limit) do
      read_scoped(store, tenant, fn ->
        store
        |> active()
        |> by_tenant(tenant)
        |> Ash.Query.filter(not is_nil(sealed_ciphertext) and kek_id != ^id)
        |> Ash.Query.select([:ref])
        |> Ash.Query.sort(ref: :asc)
        |> Ash.Query.limit(limit)
        |> Ash.read(ash_opts(store, tenant, action: :custody_read))
        |> case do
          {:ok, rows} -> {:ok, Enum.map(rows, & &1.ref)}
          {:error, _} -> {:error, :unavailable}
        end
      end)
    end

    defp reseal_refs(refs, store, keyring, tenant, id) do
      Enum.reduce_while(refs, {:ok, 0}, fn ref, {:ok, count} ->
        case reseal_older(store, keyring, ref, tenant, id) do
          {:ok, :resealed} -> {:cont, {:ok, count + 1}}
          {:ok, :skipped} -> {:cont, {:ok, count}}
          {:error, _} = error -> {:halt, error}
        end
      end)
    end

    defp reseal_older(store, keyring, ref, tenant, id) do
      mutate(store, ref, tenant, fn ->
        case read_active(store, ref, tenant, :for_update) do
          {:ok, %{kek_id: ^id}} ->
            {:ok, :skipped}

          {:ok, row} ->
            with {:ok, material} <- open(row, keyring),
                 {:ok, ^id, kek} <- current_key(keyring),
                 :ok <- write(row, tenant, :custody_seal, seal(row, material, id, kek)) do
              {:ok, :resealed}
            else
              _ -> {:error, :unavailable}
            end

          {:error, :unknown_ref} ->
            {:ok, :skipped}

          {:error, _} = error ->
            error
        end
      end)
    end

    @doc false
    def operate(store, keyring, ref, tenant, expected_kind, operation) do
      protect(fn ->
        with true <- valid_ref?(ref) and valid_scope?(store, tenant),
             {:ok, row} <-
               read_scoped(store, tenant, fn -> read_active(store, ref, tenant, nil) end),
             :ok <- assert_kind(row.kind, expected_kind),
             :ok <- admits_operation(row.kind, operation),
             {:ok, material} <- open(row, keyring) do
          compute(row.kind, operation, material)
        else
          false -> {:error, :unknown_ref}
          {:error, _} = error -> error
        end
      end)
    end

    # The caller only sees committed mutations and closed errors, never Ash,
    # database, crypto, or keyring exception terms.
    defp protect(fun) do
      fun.()
    rescue
      _ -> {:error, :unavailable}
    catch
      _, _ -> {:error, :unavailable}
    end

    defp mutate(store, ref, tenant, fun) do
      with true <- valid_ref?(ref) and valid_scope?(store, tenant),
           false <- DataLayer.in_transaction?(store) do
        commit_mutation(store, tenant, fun, :atomics.new(1, []))
      else
        _ -> {:error, :unavailable}
      end
    end

    defp commit_mutation(store, tenant, fun, committing) do
      # An error returned by the body rolls back. Only a successful body
      # can proceed to COMMIT, where the acknowledgement can be lost.
      mutation = fn ->
        result = fun.()
        if result in [:ok, {:ok, :resealed}], do: :atomics.put(committing, 1, 1)
        result
      end

      case transaction(store, tenant, tenant_setting(store), mutation, true) do
        {:ok, result} when result in [:ok, {:ok, :resealed}, {:ok, :skipped}] ->
          result

        {:error, reason}
        when reason in [
               :ref_exists,
               :ref_destroyed,
               :invalid_material,
               :tenant_mismatch,
               :unknown_ref
             ] ->
          {:error, reason}

        _ ->
          mutation_error(committing)
      end
    rescue
      _ -> mutation_error(committing)
    catch
      _, _ -> mutation_error(committing)
    end

    defp mutation_error(committing) do
      if :atomics.get(committing, 1) == 1,
        do: {:error, :indeterminate},
        else: {:error, :unavailable}
    end

    defp read_scoped(store, tenant, fun) do
      setting = tenant_setting(store)

      cond do
        is_nil(setting) ->
          fun.()

        # A caller's transaction would retain the setting for later statements.
        DataLayer.in_transaction?(store) ->
          {:error, :unavailable}

        true ->
          case transaction(store, tenant, setting, fun, false) do
            {:ok, {:ok, _} = result} -> result
            {:ok, {:error, :unknown_ref} = error} -> error
            _ -> {:error, :unavailable}
          end
      end
    end

    defp transaction(store, tenant, setting, fun, rollback_on_error?) do
      scoped = fn ->
        with :ok <- set_tenant_setting(store, setting, tenant), do: fun.()
      end

      DataLayer.transaction(store, scoped, nil, %{type: :custom, metadata: %{}},
        rollback_on_error?: rollback_on_error?
      )
    end

    defp tenant_setting(store),
      do: Spark.Dsl.Extension.get_opt(store, [:custody], :tenant_setting)

    defp set_tenant_setting(_store, nil, _tenant), do: :ok

    defp set_tenant_setting(store, setting, tenant) do
      repo = AshPostgres.DataLayer.Info.repo(store, :mutate)

      with ^repo <- AshPostgres.DataLayer.Info.repo(store, :read),
           {:ok, _} <-
             repo.query("SELECT set_config($1, $2, true)", [setting, tenant || ""], log: false) do
        :ok
      else
        _ -> {:error, :unavailable}
      end
    end

    # A row lock serializes operations on an existing binding. When two
    # inserts miss that read, both unique indexes still fence the reservation.
    defp reserve(store, ref, tenant) do
      case lock_reservation(store, ref, tenant) do
        {:ok, nil} -> insert_reservation(store, ref, tenant)
        result -> result
      end
    end

    defp lock_reservation(store, ref, tenant) do
      query = store |> by_ref(ref) |> by_tenant(tenant) |> Ash.Query.lock(:for_update)
      read_one(query, store, tenant)
    end

    defp insert_reservation(store, ref, tenant) do
      if Ash.Resource.Info.data_layer(store) == AshPostgres.DataLayer do
        repo = AshPostgres.DataLayer.Info.repo(store, :mutate)

        with {:ok, _} <- repo.query("SAVEPOINT request_seal_custody_reserve", [], log: false),
             {:ok, row} <- insert_or_lock_reservation(repo, store, ref, tenant),
             {:ok, _} <-
               repo.query("RELEASE SAVEPOINT request_seal_custody_reserve", [], log: false) do
          {:ok, row}
        else
          {:error, :tenant_mismatch} = error -> error
          _ -> {:error, :unavailable}
        end
      else
        store
        |> reservation_changeset(ref, tenant)
        |> Ash.create(ash_opts(store, tenant))
        |> reservation_result(store, tenant)
      end
    end

    # The global ref index can reject an insert even when the scoped upsert
    # has an arbiter. Restore the transaction before locking the tenant's row.
    defp insert_or_lock_reservation(repo, store, ref, tenant) do
      case upsert_reservation(store, ref, tenant) do
        {:error, :ref_conflict} ->
          with {:ok, _} <-
                 repo.query("ROLLBACK TO SAVEPOINT request_seal_custody_reserve", [],
                   log: false
                 ) do
            case lock_reservation(store, ref, tenant) do
              {:ok, nil} -> {:error, :tenant_mismatch}
              result -> result
            end
          end

        result ->
          result
      end
    end

    # Ash.create/2 rolls back the entire transaction on a data-layer error.
    # Use the reserved action's changeset and identity at the savepoint.
    defp upsert_reservation(store, ref, tenant) do
      identity = Ash.Resource.Info.identity(store, :custody_tenant_ref)

      changeset =
        store
        |> reservation_changeset(ref, tenant)
        |> Changeset.set_defaults(:create, true)
        |> Changeset.set_action_select()

      result =
        Changeset.with_hooks(
          changeset,
          fn
            %{valid?: true} = changeset ->
              case DataLayer.upsert(store, changeset, identity.keys, identity) do
                {:ok, row} -> {:ok, row, %{notifications: []}}
                {:error, :no_rollback, error} -> {:error, error}
                error -> error
              end

            changeset ->
              {:error, changeset}
          end,
          transaction?: false
        )

      case result do
        {:ok, row, _changeset, _instructions} -> reservation_result({:ok, row}, store, tenant)
        error -> reservation_result(error, store, tenant)
      end
    end

    defp reservation_changeset(store, ref, tenant) do
      Changeset.for_create(
        store,
        :custody_reserve,
        %{ref: ref, custody_tenant: tenant},
        ash_opts(store, tenant)
      )
    end

    defp reservation_result({:ok, %{custody_tenant: tenant} = row}, _store, tenant),
      do: {:ok, row}

    defp reservation_result({:ok, _}, _store, _tenant), do: {:error, :tenant_mismatch}

    defp reservation_result({:error, error}, store, _tenant) do
      if ref_conflict?(store, error),
        do: {:error, :ref_conflict},
        else: {:error, :unavailable}
    end

    defp reservation_result(_, _store, _tenant), do: {:error, :unavailable}

    # Ash can return a classified action error or roll back with its changeset.
    defp ref_conflict?(store, %Ash.Error.Invalid{errors: errors}),
      do: Enum.any?(errors, &ref_conflict?(store, &1))

    defp ref_conflict?(store, %Changeset{errors: errors}),
      do: Enum.any?(errors, &ref_conflict?(store, &1))

    defp ref_conflict?(store, %Ash.Error.Changes.InvalidAttribute{
           field: :ref,
           private_vars: vars
         }) do
      Ash.Resource.Info.data_layer(store) == AshPostgres.DataLayer and
        vars[:constraint_type] == :unique
    end

    defp ref_conflict?(_store, _error), do: false

    defp read_active(store, ref, tenant, lock) do
      query = store |> by_ref(ref) |> active() |> by_tenant(tenant) |> Ash.Query.lock(lock)

      case read_one(query, store, tenant) do
        {:ok, nil} -> {:error, :unknown_ref}
        result -> result
      end
    end

    defp active(query), do: Ash.Query.filter(query, is_nil(destroyed_at) and not is_nil(kind))
    defp by_ref(store, ref), do: Ash.Query.filter(store, ref == ^ref)
    defp by_tenant(query, nil), do: Ash.Query.filter(query, is_nil(custody_tenant))
    defp by_tenant(query, tenant), do: Ash.Query.filter(query, custody_tenant == ^tenant)

    defp read_one(query, store, tenant) do
      case Ash.read_one(query, ash_opts(store, tenant, action: :custody_read)) do
        {:ok, row} -> {:ok, row}
        {:error, _} -> {:error, :unavailable}
      end
    end

    defp ash_opts(store, tenant, extra \\ []) do
      opts = [authorize?: false] ++ extra
      if attribute_tenant?(store), do: Keyword.put(opts, :tenant, tenant), else: opts
    end

    defp write(row, tenant, action, fields) do
      opts = ash_opts(row.__struct__, tenant)

      case row
           |> Changeset.for_update(action, Map.put(fields, :updated_at, DateTime.utc_now()), opts)
           |> Ash.update(opts) do
        {:ok, _} -> :ok
        {:error, _} -> {:error, :unavailable}
      end
    end

    defp store_material(%{destroyed_at: destroyed_at}, _, _, _, _) when not is_nil(destroyed_at),
      do: {:error, :ref_destroyed}

    defp store_material(%{kind: nil} = row, keyring, material, tenant, kind) do
      if valid_material?(kind, material) do
        with {:ok, id, kek} <- current_key(keyring) do
          fields = seal(%{row | kind: kind}, material, id, kek)
          write(row, tenant, :custody_seal, Map.put(fields, :kind, kind))
        end
      else
        {:error, :invalid_material}
      end
    end

    defp store_material(%{kind: kind} = row, keyring, material, _tenant, kind) do
      if valid_material?(kind, material) do
        with {:ok, stored} <- open(row, keyring) do
          if full_match?(stored, material), do: :ok, else: {:error, :ref_exists}
        end
      else
        {:error, :ref_exists}
      end
    end

    defp store_material(_, _, _, _, _), do: {:error, :ref_exists}

    defp tombstone(%{destroyed_at: nil} = row) do
      write(row, row.custody_tenant, :custody_tombstone, %{
        kind: nil,
        destroyed_at: DateTime.utc_now(),
        sealed_ciphertext: nil,
        nonce: nil,
        kek_id: nil
      })
    end

    defp tombstone(_), do: :ok

    defp current_key(keyring) do
      protect(fn ->
        with {:ok, id, <<_::256>> = key} <- keyring_current(keyring),
             true <- valid_text?(id, 128) do
          {:ok, id, key}
        else
          _ -> {:error, :unavailable}
        end
      end)
    end

    defp fetch_key(keyring, id) do
      protect(fn ->
        with true <- valid_text?(id, 128),
             {:ok, <<_::256>> = key} <- keyring_fetch(keyring, id) do
          {:ok, key}
        else
          _ -> {:error, :unavailable}
        end
      end)
    end

    defp keyring_current({Directory, directory}), do: Directory.current_key(directory)
    defp keyring_current(module), do: module.current_key()

    defp keyring_fetch({Directory, directory}, id), do: Directory.fetch_key(directory, id)
    defp keyring_fetch(module, id), do: module.fetch_key(id)

    defp seal(row, material, id, kek) do
      nonce = :crypto.strong_rand_bytes(@nonce_size)

      {ciphertext, tag} =
        :crypto.crypto_one_time_aead(
          :aes_256_gcm,
          kek,
          nonce,
          material,
          aad(row),
          @tag_size,
          true
        )

      %{sealed_ciphertext: ciphertext <> tag, nonce: nonce, kek_id: id}
    end

    defp open(
           %{
             record_version: @format_version,
             nonce: <<_::binary-size(@nonce_size)>> = nonce,
             sealed_ciphertext: encrypted,
             kek_id: id
           } = row,
           keyring
         )
         when is_binary(encrypted) and byte_size(encrypted) > @tag_size do
      size = byte_size(encrypted) - @tag_size
      ciphertext = binary_part(encrypted, 0, size)
      tag = binary_part(encrypted, size, @tag_size)

      with {:ok, kek} <- fetch_key(keyring, id),
           material when is_binary(material) <-
             :crypto.crypto_one_time_aead(
               :aes_256_gcm,
               kek,
               nonce,
               ciphertext,
               aad(row),
               tag,
               false
             ),
           true <- valid_material?(row.kind, material) do
        {:ok, material}
      else
        _ -> {:error, :unavailable}
      end
    end

    defp open(_, _), do: {:error, :unavailable}

    # Versioned, length-delimited fields with a distinct nil tenant encoding.
    defp aad(%{record_version: version, ref: ref, custody_tenant: tenant, kind: kind}) do
      tenant =
        case tenant do
          nil -> <<0>>
          text -> <<1, byte_size(text)::64, text::binary>>
        end

      label = Atom.to_string(kind)

      <<"request_seal ash_hooks custody\0", version, byte_size(ref), ref::binary, tenant::binary,
        byte_size(label), label::binary>>
    end

    defp assert_kind(code, kind) do
      if code == kind_code(kind), do: :ok, else: {:error, :kind_mismatch}
    end

    defp admits_operation(kind, {:sign, _})
         when kind in [:sender_sha1, :sender_sha256, :sender_sha384, :sender_sha512],
         do: {:error, :not_signable}

    defp admits_operation(kind, :public_key) when kind != :v1a, do: {:error, :no_public_half}

    defp admits_operation(kind, :fingerprint) when kind not in [:v1, :v1a],
      do: {:error, :no_fingerprint}

    defp admits_operation(_, _), do: :ok

    defp compute(:v1a, {:sign, input}, seed),
      do: {:ok, :crypto.sign(:eddsa, :none, input, [seed, :ed25519])}

    defp compute(kind, {:sign, input}, material),
      do: {:ok, :crypto.mac(:hmac, digest(kind), material, input)}

    defp compute(:v1a, {:verify, input, signature}, seed) do
      valid? =
        match?(<<_::512>>, signature) and
          :crypto.verify(:eddsa, :none, input, signature, [ed25519_public(seed), :ed25519])

      signature_result(valid?)
    end

    defp compute(kind, {:verify, input, signature}, material) do
      expected = :crypto.mac(:hmac, digest(kind), material, input)
      signature_result(full_match?(expected, signature))
    end

    defp compute(:v1a, :public_key, seed), do: {:ok, ed25519_public(seed)}
    defp compute(:v1, :fingerprint, material), do: fingerprint_digest("v1", material)
    defp compute(:v1a, :fingerprint, seed), do: fingerprint_digest("v1a", ed25519_public(seed))

    defp signature_result(true), do: :ok
    defp signature_result(false), do: {:error, :invalid_signature}

    defp full_match?(expected, candidate) do
      is_binary(candidate) and byte_size(expected) == byte_size(candidate) and
        :crypto.hash_equals(expected, candidate)
    end

    defp ed25519_public(seed) do
      {public, _} = :crypto.generate_key(:eddsa, :ed25519, seed)
      public
    end

    defp fingerprint_digest(version, material) do
      digest =
        :crypto.hash(:sha256, [
          "ash_hooks key fingerprint v1\0standard_webhooks.",
          version,
          0,
          material
        ])

      {:ok, binary_part(digest, 0, 16)}
    end

    defp kind_code({:standard_webhooks, :v1}), do: :v1
    defp kind_code({:standard_webhooks, :v1a}), do: :v1a
    defp kind_code({:sender_hmac, :sha1}), do: :sender_sha1
    defp kind_code({:sender_hmac, :sha256}), do: :sender_sha256
    defp kind_code({:sender_hmac, :sha384}), do: :sender_sha384
    defp kind_code({:sender_hmac, :sha512}), do: :sender_sha512
    defp kind_code({:legacy_hmac, :sha256}), do: :legacy_sha256
    defp kind_code(_), do: nil

    defp valid_material?(kind, bytes) when is_binary(bytes) do
      size = byte_size(bytes)

      case kind do
        :v1 ->
          size in 24..64

        :v1a ->
          size == 32

        :legacy_sha256 ->
          size > 0

        sender when sender in [:sender_sha1, :sender_sha256, :sender_sha384, :sender_sha512] ->
          size in 1..16_384

        nil ->
          false
      end
    end

    defp valid_material?(_, _), do: false

    defp digest(:v1), do: :sha256
    defp digest(:legacy_sha256), do: :sha256
    defp digest(:sender_sha1), do: :sha
    defp digest(:sender_sha256), do: :sha256
    defp digest(:sender_sha384), do: :sha384
    defp digest(:sender_sha512), do: :sha512

    defp valid_ref?(ref), do: valid_text?(ref, 40)
    defp valid_scope?(store, nil), do: not attribute_tenant?(store)
    defp valid_scope?(_store, tenant), do: is_binary(tenant) and String.valid?(tenant)

    defp attribute_tenant?(store),
      do: Ash.Resource.Info.multitenancy_strategy(store) == :attribute

    defp valid_text?(text, limit) do
      is_binary(text) and byte_size(text) in 1..limit and String.valid?(text) and
        :binary.match(text, <<0>>) == :nomatch
    end
  end
end
