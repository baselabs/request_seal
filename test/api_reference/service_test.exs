# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.APIReference.ServiceTest do
  use ExUnit.Case, async: true

  doctest RequestSeal.Service
  doctest RequestSeal.Service.Policy
end
