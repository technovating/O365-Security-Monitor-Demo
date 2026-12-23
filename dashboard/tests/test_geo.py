from dashboard import geo


def test_locate_known_state_returns_its_centroid():
    assert geo.locate("Texas", "US") == geo.US_STATE_CENTROIDS["Texas"]


def test_locate_falls_back_to_country_when_state_unknown():
    assert geo.locate(None, "GB") == geo.COUNTRY_CENTROIDS["GB"]
    assert geo.locate("Nonexistent Province", "GB") == geo.COUNTRY_CENTROIDS["GB"]


def test_locate_returns_none_when_neither_resolves():
    assert geo.locate(None, None) is None
    assert geo.locate("Nowhere", "ZZ") is None


def test_all_state_and_country_centroids_are_valid_lat_lon():
    for table in (geo.US_STATE_CENTROIDS, geo.COUNTRY_CENTROIDS):
        for name, (lat, lon) in table.items():
            assert -90 <= lat <= 90, f"{name} latitude out of range"
            assert -180 <= lon <= 180, f"{name} longitude out of range"
