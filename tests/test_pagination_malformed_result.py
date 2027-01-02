from __future__ import annotations

import unittest

from mcp_doctor.diagnostics import ProbeProtocolError
from mcp_doctor.limits import ProbeLimits
from mcp_doctor.pagination import collect_tools_paginated_session


class PaginationMalformedResultTests(unittest.TestCase):
    def test_non_dict_tools_list_result_raises_protocol_error(self) -> None:
        for bad_result in (None, [], "bad", 42):
            with self.subTest(bad_result=bad_result):
                with self.assertRaises(ProbeProtocolError):
                    collect_tools_paginated_session(
                        lambda _method, _params, timeout_seconds=1.0, r=bad_result: r,
                        ProbeLimits(),
                        effective_timeout=2.0,
                    )


if __name__ == "__main__":
    unittest.main()
