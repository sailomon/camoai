# Expanding partial entities

After the first ONNX decoding pass, CamoAI checks up to 128 bytes on each side of an accepted entity. Expansion requires a peak token confidence of at least 0.90. It runs after subword repair and before overlap resolution. It preserves the original masking or redaction action.

- `PER`, `PERSON` and `NAME` can pick up attached surname components, dotted initials and selected particles. For example, a prediction of `Nowak` can cover `J. Nowak-Król`. A space and an ordinary capitalized word alone give insufficient evidence to join two names.
- `ADDRESS`, `ADDR` and `STREET_ADDRESS` can pick up a leading house number for common English street suffixes and a numbered apartment, suite or unit. A trailing bare number stays outside the span.

These rules use the original UTF-8 bytes. They cannot recover a missed entity without a prediction, and a prediction produced only by the optional recheck does not receive this expansion. The `trusted_entity_boundaries` core test uses synthetic partial predictions to verify byte offsets and reversible masking independently of model weights.
