def get_user(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")   # VULN
    return cursor.fetchall()
