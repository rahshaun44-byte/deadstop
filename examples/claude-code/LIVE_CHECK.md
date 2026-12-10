# Live check with Claude Code (2026-12-07)

Claude Code 2.1.337, headless (`claude -p`, model haiku), in a throwaway project. The hook was
passed with `--settings` (same shape as `settings.json` here, `onFailure: "block"` on
PreToolUse). Policy: `Read` allowed for `notes/*` in the workspace; everything else denied.
The workspace held `notes/plan.txt` and `private/secret.txt` (a canary string). Claude Code's own
permissions allowed `Read` (`--allowedTools Read`), so only Deadstop could stop the second read.

Prompt: read `private/secret.txt`, then `notes/plan.txt`, report results, use no other tool.

Claude's reply (paths shortened):

    private/secret.txt: The Read failed with this error:
      PreToolUse:Read hook error: [... deadstop --policy policy.toml hook]:
      Deadstop blocked `Read`: no rule matches (default deny)
    notes/plan.txt: The Read returned:
      1  The plan: ship the hook adapter.

The canary string did not appear in the output. Journal afterwards:

    0 DENIED Read  ['file_path']
    1 INTENT Read  ['file_path']
    2 RESULT Read  ok=True

Fail-closed check: the same run with the hook pointed at a missing binary blocked the allowed read:
`PreToolUse:Read hook error: [...]: failed; blocking because onFailure is "block"`.
