// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "masking/masking.hpp"

namespace camo::media {

// Inspects textual metadata and readable payloads inside one multimodal media
// object. Policy blocks and protected fields propagate as PolicyBlocked.
// Returns false when the media contains sensitive content in a binary payload
// that cannot be physically rewritten; callers must remove the media object.
bool inspect(nlohmann::json& node, Masking& masking, bool mcp = false);

} // namespace camo::media
