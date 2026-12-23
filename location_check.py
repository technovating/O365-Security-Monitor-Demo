def check_location(login_state, login_country, allowed_states, allowed_countries):
    if login_state not in allowed_states:
        return False

    if login_country not in allowed_countries:
        return False

    return True