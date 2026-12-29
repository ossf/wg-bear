import unittest

from compare import compare, inventory


class OverlapTests(unittest.TestCase):
    def test_alias_scoped_name_and_nested_copies(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"name": "root", "version": "1"},
            "node_modules/alias": {"name": "@org/pkg", "version": "1"},
            "node_modules/a/node_modules/@org/pkg": {"version": "1"},
            "node_modules/b/node_modules/@org/pkg": {"version": "2"},
        }}
        self.assertEqual(inventory(lock), {"@org/pkg": {"1", "2"}})

    def test_partial_overlap_preserves_unmatched_versions(self):
        self.assertEqual(list(compare({"a": {"1", "2"}}, {"a": {"2", "3"}})),
                         [("a", "partial", ["2"], ["1"], ["3"])])

    def test_subset_is_partial(self):
        self.assertEqual(list(compare({"a": {"1"}}, {"a": {"1", "2"}})),
                         [("a", "partial", ["1"], [], ["2"])])

    def test_only_shared_names_are_classified(self):
        left = {"a": {"1"}, "b": {"1"}, "c": {"2"}}
        right = {"a": {"2"}, "b": {"1"}, "d": {"2"}}
        self.assertEqual(list(compare(left, right)), [
            ("a", "disjoint", [], ["1"], ["2"]),
            ("b", "identical", ["1"], [], []),
        ])

    def test_unsupported_inputs_fail_explicitly(self):
        for lock in ({"lockfileVersion": 2},
                     {"lockfileVersion": 3, "packages": {"node_modules/x": {"link": True}}},
                     {"lockfileVersion": 3, "packages": {"node_modules/x": {}}}):
            with self.subTest(lock=lock), self.assertRaises(ValueError):
                inventory(lock)
