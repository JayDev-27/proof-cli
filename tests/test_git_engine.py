from proof.git_engine import parse_unified_diff

DIFF = """diff --git a/foo.py b/foo.py
index 1111111..2222222 100644
--- a/foo.py
+++ b/foo.py
@@ -10,3 +10,5 @@ def existing():
     pass
+
+def new_function():
+    return 42
"""


def test_parse_unified_diff_tracks_new_line_numbers():
    parsed = parse_unified_diff(DIFF)
    assert "foo.py" in parsed
    added = parsed["foo.py"].added_lines
    contents = [line.content for line in added]
    assert "def new_function():" in contents
    assert "    return 42" in contents
    # First hunk starts at new-file line 10; the two context/blank lines
    # before the additions should push the new function to line 13.
    new_function_line = next(line for line in added if "new_function" in line.content)
    assert new_function_line.line_no == 12
