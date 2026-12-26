#!/bin/bash
set -e

# Jalankan MariaDB
service mariadb start

# Tunggu hingga siap
until mysqladmin ping -u root --silent; do
    sleep 1
done

# Buat database dan user untuk tiap domain (idempoten saat container restart)
# Password asli disimpan di /root/ (di luar webroot) agar injector yang menimpa
# wp-config.php tidak pernah bisa mengubah kredensial DB lewat restart.
for i in 1 2 3 4 5; do
    DB_NAME="wordpress_domain${i}"
    DB_USER="wp_user_${i}"
    CFG="/home/domain${i}.ac.id/public_html/wp-config.php"
    PASS_FILE="/root/.wp_db_pass_${i}"

    mysql -u root -e "CREATE DATABASE IF NOT EXISTS ${DB_NAME};"

    USER_EXISTS="$(mysql -u root -N -B -e \
        "SELECT COUNT(*) FROM mysql.user WHERE User='${DB_USER}' AND Host='localhost';")"

    if [ "${USER_EXISTS}" = "0" ] || [ ! -s "${PASS_FILE}" ]; then
        # User baru atau file password hilang (container di-recreate):
        # (re)buat user dengan password baru yang sinkron dengan wp-config.php.
        DB_PASS="$(openssl rand -base64 12)"
        mysql -u root -e "DROP USER IF EXISTS '${DB_USER}'@'localhost';"
        mysql -u root -e "CREATE USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';"
        printf '%s' "${DB_PASS}" > "${PASS_FILE}"
        chmod 600 "${PASS_FILE}"

        sed -i "s|database_name_here|${DB_NAME}|" "${CFG}"
        sed -i "s|username_here|${DB_USER}|" "${CFG}"
        sed -i "s|password_here|${DB_PASS}|" "${CFG}"
    else
        # Normal restart: pulihkan wp-config.php dari password asli yang tersimpan.
        # Ini mengembalikan WordPress bila injector menimpa file tersebut.
        DB_PASS="$(cat "${PASS_FILE}")"
        mysql -u root -e "ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';"
        sed -i -E "s|define\('DB_PASSWORD', '[^']*'\)|define('DB_PASSWORD', '${DB_PASS}')|" "${CFG}"
    fi

    mysql -u root -e "GRANT ALL PRIVILEGES ON ${DB_NAME}.* TO '${DB_USER}'@'localhost';"
    mysql -u root -e "FLUSH PRIVILEGES;"
done

# Daftarkan Wazuh agent jika belum terdaftar, lalu jalankan
/register-agent.sh
/var/ossec/bin/wazuh-control start

# Jalankan Apache di foreground
exec apachectl -D FOREGROUND
