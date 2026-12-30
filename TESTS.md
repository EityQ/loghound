# Tests — loghound

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**59 tests total.**

## tests.test_cli.TestAnalyzeCommand

- `test_bare_flags_mean_analyze`
- `test_example_logs_full_story`
- `test_example_logs_json`
- `test_fail_on_above_findings_exits_0`
- `test_fail_on_critical_exits_1`
- `test_min_severity_filter`
- `test_stdin_web_log`
- `test_unrecognizable_input_is_runtime_error`

## tests.test_cli.TestCliBasics

- `test_analyze_help_has_examples`
- `test_both_stdin_is_usage_error`
- `test_help`
- `test_missing_file_is_runtime_error_one_line`
- `test_no_command_is_usage_error`
- `test_no_inputs_is_usage_error`
- `test_version`
- `test_window_out_of_range_is_usage_error`

## tests.test_correlate.TestAttributionAndScoring

- `test_actors_sorted_by_score_descending`
- `test_authorized_keys_finding`
- `test_score_capped_at_100`
- `test_severity_bands`
- `test_story_is_chronological`
- `test_sudo_attributed_by_username_match`
- `test_sudo_by_other_user_not_attributed_to_actor`
- `test_sudo_useradd_counts_as_persistence`
- `test_sudo_weight_doubled_after_compromise`
- `test_user_created_attributed_by_timing_low_confidence`
- `test_user_created_outside_window_unattributed`

## tests.test_correlate.TestDetectionThresholds

- `test_brute_force_at_threshold`
- `test_brute_force_below_threshold_not_reported`
- `test_brute_force_spread_outside_window_does_not_fire`
- `test_clean_success_is_info_actor`
- `test_normal_browsing_not_reported`
- `test_not_found_burst_and_sensitive_probing`
- `test_password_spraying_distinct_users`
- `test_spraying_counts_invalid_user_lines`
- `test_success_after_failures`
- `test_window_boundary_is_inclusive`

## tests.test_parsers.TestAuthParser

- `test_accepted_publickey`
- `test_adduser_new_user`
- `test_authorized_keys_indicator_extracts_user`
- `test_failed_invalid_user_flagged`
- `test_failed_password`
- `test_hostname_source_rejected`
- `test_invalid_user_line`
- `test_ipv6_source`
- `test_iso_offset_converted_to_utc`
- `test_iso_timestamp_line`
- `test_parse_log_counts_unparsed_and_skips_comments`
- `test_sudo_command`
- `test_sudo_failure`
- `test_unrecognized_line_is_none`
- `test_useradd_new_user`

## tests.test_parsers.TestWebParser

- `test_combined_format`
- `test_common_format_without_referer_agent`
- `test_garbage_line_is_none`
- `test_parse_web_log_sorts_by_time`
- `test_query_string_kept_but_ignored_for_sensitivity`
- `test_sensitive_path_fragments`
- `test_timezone_offset_converted_to_utc`
