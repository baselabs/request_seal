# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.APIReference.AuthorityTest do
  use ExUnit.Case, async: true

  doctest RequestSeal.Authority
  doctest RequestSeal.Authority.Policy
  doctest RequestSeal.Authority.Response
  doctest RequestSeal.Authority.Response.Policy
end
