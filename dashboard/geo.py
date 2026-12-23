"""Static state/country centroid lookup for the alerts map.

Graph sign-in location data (state/country on DetectionEvent) has no
lat/lon -- only a state or country name. There's no per-alert coordinate to
plot, so alerts are geolocated at their state's (or, absent a state, their
country's) centroid: real geocoding would need a live external API, which
this dashboard deliberately has none of anywhere else. An alert whose
state/country isn't in either table below has nowhere to plot and is
dropped, not placed at (0, 0).

State names match what Microsoft Graph's signInLocation.state returns
(full US state names, e.g. "Texas"); country codes match countryOrRegion
(ISO 3166-1 alpha-2, e.g. "US").
"""

US_STATE_CENTROIDS: dict[str, tuple[float, float]] = {
    "Alabama": (32.806671, -86.791130),
    "Alaska": (61.370716, -152.404419),
    "Arizona": (33.729759, -111.431221),
    "Arkansas": (34.969704, -92.373123),
    "California": (36.116203, -119.681564),
    "Colorado": (39.059811, -105.311104),
    "Connecticut": (41.597782, -72.755371),
    "Delaware": (39.318523, -75.507141),
    "District of Columbia": (38.897438, -77.026817),
    "Florida": (27.766279, -81.686783),
    "Georgia": (33.040619, -83.643074),
    "Hawaii": (21.094318, -157.498337),
    "Idaho": (44.240459, -114.478828),
    "Illinois": (40.349457, -88.986137),
    "Indiana": (39.849426, -86.258278),
    "Iowa": (42.011539, -93.210526),
    "Kansas": (38.526600, -96.726486),
    "Kentucky": (37.668140, -84.670067),
    "Louisiana": (31.169546, -91.867805),
    "Maine": (44.693947, -69.381927),
    "Maryland": (39.063946, -76.802101),
    "Massachusetts": (42.230171, -71.530106),
    "Michigan": (43.326618, -84.536095),
    "Minnesota": (45.694454, -93.900192),
    "Mississippi": (32.741646, -89.678696),
    "Missouri": (38.456085, -92.288368),
    "Montana": (46.921925, -110.454353),
    "Nebraska": (41.125370, -98.268082),
    "Nevada": (38.313515, -117.055374),
    "New Hampshire": (43.452492, -71.563896),
    "New Jersey": (40.298904, -74.521011),
    "New Mexico": (34.840515, -106.248482),
    "New York": (42.165726, -74.948051),
    "North Carolina": (35.630066, -79.806419),
    "North Dakota": (47.528912, -99.784012),
    "Ohio": (40.388783, -82.764915),
    "Oklahoma": (35.565342, -96.928917),
    "Oregon": (44.572021, -122.070938),
    "Pennsylvania": (40.590752, -77.209755),
    "Rhode Island": (41.680893, -71.511780),
    "South Carolina": (33.856892, -80.945007),
    "South Dakota": (44.299782, -99.438828),
    "Tennessee": (35.747845, -86.692345),
    "Texas": (31.054487, -97.563461),
    "Utah": (40.150032, -111.862434),
    "Vermont": (44.045876, -72.710686),
    "Virginia": (37.769337, -78.169968),
    "Washington": (47.400902, -121.490494),
    "West Virginia": (38.491226, -80.954453),
    "Wisconsin": (44.268543, -89.616508),
    "Wyoming": (42.755966, -107.302490),
}

# Fallback only for alerts with no state -- deliberately small, covering
# the countries realistic for impossible-travel/location-mismatch alerts
# rather than a full ISO-3166 table.
COUNTRY_CENTROIDS: dict[str, tuple[float, float]] = {
    "US": (39.828175, -98.579500),
    "CA": (56.130366, -106.346771),
    "MX": (23.634501, -102.552784),
    "GB": (55.378051, -3.435973),
    "FR": (46.227638, 2.213749),
    "DE": (51.165691, 10.451526),
    "NL": (52.132633, 5.291266),
    "IE": (53.412910, -8.243890),
    "CN": (35.861660, 104.195397),
    "RU": (61.524010, 105.318756),
    "IN": (20.593684, 78.962880),
    "BR": (-14.235004, -51.925280),
    "NG": (9.081999, 8.675277),
    "VN": (14.058324, 108.277199),
    "UA": (48.379433, 31.165581),
    "KR": (35.907757, 127.766922),
    "JP": (36.204824, 138.252924),
    "SG": (1.352083, 103.819836),
    "AU": (-25.274398, 133.775136),
}


def locate(state: str | None, country: str | None) -> tuple[float, float] | None:
    if state and state in US_STATE_CENTROIDS:
        return US_STATE_CENTROIDS[state]
    if country and country in COUNTRY_CENTROIDS:
        return COUNTRY_CENTROIDS[country]
    return None
