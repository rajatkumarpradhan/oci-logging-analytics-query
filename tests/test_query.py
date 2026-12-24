import unittest

from lqa.query import QueryError, parse


class ParseTests(unittest.TestCase):
    def test_a_filter_with_no_commands(self):
        query = parse("'Log Source' = 'OCI Audit Logs'")
        self.assertEqual(query.filter_text, "'Log Source' = 'OCI Audit Logs'")
        self.assertEqual(query.commands, ())

    def test_commands_are_split_on_top_level_pipes(self):
        query = parse(
            "'Log Source' = 'OCI VCN Flow Logs' | stats count() as hits by 'Source IP' | sort -hits | head 20"
        )
        self.assertEqual(query.command_names(), ("stats", "sort", "head"))
        self.assertEqual(query.commands[1].body, "-hits")
        self.assertEqual(query.commands[2].body, "20")
        self.assertEqual([item.position for item in query.commands], [0, 1, 2])

    def test_a_pipe_inside_quotes_is_not_a_split(self):
        query = parse("'Log Source' = 'a | b' | stats count()")
        self.assertEqual(len(query.commands), 1)
        self.assertIn("a | b", query.filter_text)

    def test_command_names_are_lowercased(self):
        self.assertEqual(parse("'a' = 1 | STATS count()").command_names(), ("stats",))

    def test_a_command_with_no_body(self):
        query = parse("'a' = 1 | fields")
        self.assertEqual(query.commands[0].body, "")

    def test_select_all_recognises_a_bare_star(self):
        self.assertTrue(parse("*").is_select_all)
        self.assertTrue(parse("  *  | head 5").is_select_all)
        self.assertFalse(parse("'a' = 1").is_select_all)

    def test_fields_come_from_the_left_of_a_comparison(self):
        query = parse("'Log Source' = 'OCI Audit Logs' and Severity = 'High'")
        self.assertEqual(query.fields(), {"Log Source", "Severity"})

    def test_log_sources_lists_named_sources(self):
        query = parse("'Log Source' = 'OCI VCN Flow Logs' and 'Action' = 'ACCEPT'")
        self.assertEqual(query.log_sources(), ("OCI VCN Flow Logs",))

    def test_command_lookup_returns_none_when_absent(self):
        query = parse("'a' = 1 | stats count()")
        self.assertIsNotNone(query.command("stats"))
        self.assertIsNone(query.command("head"))

    def test_text_is_stripped(self):
        self.assertEqual(parse("  'a' = 1  ").text, "'a' = 1")


class ParseErrorTests(unittest.TestCase):
    def test_an_empty_query_is_refused(self):
        with self.assertRaisesRegex(QueryError, "empty"):
            parse("   ")

    def test_a_leading_pipe_is_refused(self):
        with self.assertRaisesRegex(QueryError, "starts with a pipe"):
            parse("| stats count()")

    def test_a_trailing_pipe_is_refused(self):
        with self.assertRaisesRegex(QueryError, "followed by nothing"):
            parse("'a' = 1 | stats count() |")

    def test_a_double_pipe_is_refused(self):
        with self.assertRaisesRegex(QueryError, "followed by nothing"):
            parse("'a' = 1 || stats count()")

    def test_an_unclosed_quote_is_refused(self):
        with self.assertRaisesRegex(QueryError, "never closed"):
            parse("'Log Source' = 'OCI Audit Logs")

    def test_an_unclosed_parenthesis_is_refused(self):
        with self.assertRaisesRegex(QueryError, "parenthesis is never closed"):
            parse("('a' = 1")

    def test_an_extra_closing_parenthesis_is_refused(self):
        with self.assertRaisesRegex(QueryError, "no opening one"):
            parse("'a' = 1)")

    def test_the_error_carries_the_position(self):
        try:
            parse("'a' = 1 |")
        except QueryError as error:
            self.assertEqual(error.position, 9)
        else:
            self.fail("a trailing pipe should not parse")


if __name__ == "__main__":
    unittest.main()
