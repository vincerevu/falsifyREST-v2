from falsifyrest.grid.axes import DeclaredChannel
from falsifyrest.pipeline import declared_channel_key


def test_declared_channel_key_accepts_list_and_dict_query_values():
    a = DeclaredChannel(name="DECL_a", path_template="/api/v3/work_packages", query={"filters": [{"status": {"operator": "o"}}], "ids": [1, 2]})
    b = DeclaredChannel(name="DECL_b", path_template="/api/v3/work_packages", query={"ids": [1, 2], "filters": [{"status": {"operator": "o"}}]})
    c = DeclaredChannel(name="DECL_c", path_template="/api/v3/work_packages", query={"ids": [2, 1]})
    known = {declared_channel_key(a)}
    assert declared_channel_key(b) in known
    assert declared_channel_key(c) not in known


def test_declared_channel_key_matches_plain_queries():
    a = DeclaredChannel(name="DECL_a", path_template="/x", query={"q": "1"})
    b = DeclaredChannel(name="DECL_b", path_template="/x", query={"q": "1"})
    assert declared_channel_key(a) == declared_channel_key(b)
