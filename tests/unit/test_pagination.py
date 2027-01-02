import unittest
from unittest.mock import call, patch

from mantisbase_sdk import MantisBase


class PaginationTests(unittest.TestCase):
    def setUp(self):
        self.entity = MantisBase("http://localhost").entity("posts")

    def test_follows_cursors_and_defaults_limit(self):
        pages = [
            {"items": [{"id": "1"}], "has_more": True, "cursor": "next"},
            {"items": [{"id": "2"}], "has_more": False},
        ]
        with patch.object(self.entity, "get_list", side_effect=pages) as get_list:
            self.assertEqual(self.entity.get_full_list(), [{"id": "1"}, {"id": "2"}])
        self.assertEqual(
            get_list.call_args_list,
            [
                call(after=None, limit=100),
                call(after="next", limit=100),
            ],
        )

    def test_missing_cursor_raises_instead_of_returning_partial_results(self):
        with (
            patch.object(
                self.entity,
                "get_list",
                return_value={
                    "items": [{"id": "1"}],
                    "has_more": True,
                    "cursor": None,
                },
            ),
            self.assertRaisesRegex(RuntimeError, "no cursor"),
        ):
            self.entity.get_full_list()

    def test_repeated_cursor_including_initial_after_raises(self):
        pages = [
            {"items": [], "has_more": True, "cursor": "second"},
            {"items": [], "has_more": True, "cursor": "first"},
        ]
        with (
            patch.object(self.entity, "get_list", side_effect=pages),
            self.assertRaisesRegex(RuntimeError, "did not advance"),
        ):
            self.entity.get_full_list(after="first")

    def test_zero_limit_is_forwarded(self):
        with patch.object(self.entity, "get_list", return_value={"items": []}) as get_list:
            self.assertEqual(self.entity.get_full_list(limit=0), [])
        get_list.assert_called_once_with(after=None, limit=0)
