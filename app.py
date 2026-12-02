from flask import Flask, render_template, request, redirect, session, flash
from database import get_db_connection
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import date, datetime, timedelta
from urllib.parse import urlparse
import os
import uuid
import secrets


# =====================================
# APP CONFIGURATION
# =====================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "fittrack_secret_key_2026"
)

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")

UPLOAD_FOLDER = os.path.join("static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    "image": {"jpg", "jpeg", "png", "gif", "webp"},
    "video": {"mp4", "mov", "avi", "webm"}
}


# =====================================
# HELPER FUNCTIONS
# =====================================

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return function(*args, **kwargs)
    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect("/admin/login")
        return function(*args, **kwargs)
    return wrapper


def get_user_connection():
    return get_db_connection()


def allowed_file(filename, media_type):
    if "." not in filename:
        return False

    extension = filename.rsplit(".", 1)[1].lower()

    return extension in ALLOWED_EXTENSIONS.get(media_type, set())


def valid_date(value):
    try:
        date.fromisoformat(value)
        return True
    except (ValueError, TypeError):
        return False


def valid_time(value):
    if not value:
        return True

    try:
        datetime.strptime(value, "%H:%M")
        return True
    except ValueError:
        return False


# =====================================
# HOME PAGE
# =====================================

@app.route("/")
def home():
    return render_template("index.html")


# =====================================
# ADMIN LOGIN
# =====================================

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if (
            username == ADMIN_USERNAME
            and ADMIN_PASSWORD_HASH
            and check_password_hash(ADMIN_PASSWORD_HASH, password)
        ):
            session.clear()
            session["is_admin"] = True

            return redirect("/admin/dashboard")

        flash("Invalid admin username or password!", "error")
        return redirect("/admin/login")

    return render_template("admin_login.html")


# =====================================
# ADMIN DASHBOARD
# =====================================

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT COUNT(*) AS total FROM users")
        total_users = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM exercises")
        total_exercises = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM password_reset_requests
            WHERE status='Pending'
        """)
        pending_requests = cursor.fetchone()["total"]

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "admin_dashboard.html",
        total_users=total_users,
        total_exercises=total_exercises,
        pending_requests=pending_requests
    )


# =====================================
# FORGOT PASSWORD
# =====================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        phone = request.form.get("phone", "").strip()

        conn = get_user_connection()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                SELECT id FROM users
                WHERE username=%s AND phone=%s
            """, (username, phone))

            user = cursor.fetchone()

            if not user:

                flash(
                    "Username or registered mobile number is incorrect!",
                    "error"
                )

            else:

                cursor.execute("""
                    SELECT id FROM password_reset_requests
                    WHERE user_id=%s AND status='Pending'
                """, (user[0],))

                existing_request = cursor.fetchone()

                if existing_request:

                    flash(
                        "Your recovery request is already pending!",
                        "info"
                    )

                else:

                    cursor.execute("""
                        INSERT INTO password_reset_requests (user_id)
                        VALUES (%s)
                    """, (user[0],))

                    conn.commit()

                    flash(
                        "Your password recovery request has been successfully submitted!",
                        "success"
                    )

        finally:
            cursor.close()
            conn.close()

        return redirect("/forgot-password")

    return render_template("forgot_password.html")

@app.route("/recovery-status", methods=["GET", "POST"])
def recovery_status():

    recovery = None
    reset_link = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        phone = request.form.get("phone", "").strip()

        conn = get_user_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT pr.status, pr.reset_token, pr.token_expiry
                FROM password_reset_requests pr
                JOIN users u ON u.id = pr.user_id
                WHERE u.username=%s AND u.phone=%s
                ORDER BY pr.id DESC
                LIMIT 1
            """, (username, phone))

            recovery = cursor.fetchone()

            if recovery and recovery["status"] == "Approved":
                if recovery["reset_token"] and recovery["token_expiry"]:
                    cursor.execute("""
                        SELECT id
                        FROM password_reset_requests
                        WHERE reset_token=%s AND token_expiry > NOW()
                    """, (recovery["reset_token"],))

                    if cursor.fetchone():
                        reset_link = (
                            request.host_url.rstrip("/")
                            + "/reset-password/"
                            + recovery["reset_token"]
                        )

        finally:
            cursor.close()
            conn.close()

        if not recovery:
            flash("No recovery request found for these details!", "error")

    return render_template(
        "recovery_status.html",
        recovery=recovery,
        reset_link=reset_link
    )

# =====================================
# ADMIN RECOVERY REQUESTS
# =====================================

@app.route("/admin/requests")
@admin_required
def admin_requests():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                r.id,
                u.username,
                u.phone,
                r.status,
                r.created_at
            FROM password_reset_requests r
            JOIN users u ON r.user_id = u.id
            ORDER BY r.created_at DESC
        """)

        requests_list = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "admin_requests.html",
        requests=requests_list
    )


# =====================================
# APPROVE PASSWORD RESET REQUEST
# =====================================

@app.route("/admin/approve/<int:request_id>", methods=["POST"])
@admin_required
def approve_request(request_id):

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id
            FROM password_reset_requests
            WHERE id=%s AND status='Pending'
        """, (request_id,))

        reset_request = cursor.fetchone()

        if not reset_request:
            flash("Request not found or already processed!", "error")
            return redirect("/admin/requests")

        token = secrets.token_urlsafe(32)
        expiry = datetime.now() + timedelta(minutes=15)

        cursor.execute("""
            UPDATE password_reset_requests
            SET status='Approved',
                reset_token=%s,
                token_expiry=%s
            WHERE id=%s
        """, (token, expiry, request_id))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    reset_link = (
        request.host_url.rstrip("/")
        + "/reset-password/"
        + token
    )

    flash(
        "Request approved. Share this reset link only with the verified user: "
        + reset_link,
        "success"
    )

    return redirect("/admin/requests")


# =====================================
# REJECT PASSWORD RESET REQUEST
# =====================================

@app.route("/admin/reject/<int:request_id>", methods=["POST"])
@admin_required
def reject_request(request_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            UPDATE password_reset_requests
            SET status='Rejected',
                reset_token=NULL,
                token_expiry=NULL
            WHERE id=%s AND status='Pending'
        """, (request_id,))

        conn.commit()

        if cursor.rowcount == 0:
            flash("Request not found or already processed!", "error")
        else:
            flash("Request rejected!", "success")

    finally:
        cursor.close()
        conn.close()

    return redirect("/admin/requests")


# =====================================
# RESET PASSWORD
# =====================================

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            SELECT id, user_id
            FROM password_reset_requests
            WHERE reset_token=%s
            AND status='Approved'
            AND token_expiry > NOW()
        """, (token,))

        data = cursor.fetchone()

        if not data:
            return "Invalid or expired reset link!", 400

        if request.method == "POST":

            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")

            if password != confirm or len(password) < 8:
                flash(
                    "Passwords must match and contain at least 8 characters!",
                    "error"
                )
                return redirect("/reset-password/" + token)

            hashed = generate_password_hash(password)

            cursor.execute("""
                UPDATE users
                SET password=%s
                WHERE id=%s
            """, (hashed, data[1]))

            cursor.execute("""
                UPDATE password_reset_requests
                SET reset_token=NULL,
                    token_expiry=NULL,
                    status='Completed'
                WHERE id=%s
            """, (data[0],))

            conn.commit()

            flash(
                "Password reset successfully! Please login.",
                "success"
            )

            return redirect("/login")

    finally:
        cursor.close()
        conn.close()

    return render_template("reset_password.html", token=token)


# =====================================
# ADMIN USERS
# =====================================

@app.route("/admin/users")
@admin_required
def admin_users():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id, full_name, username, phone, created_at
            FROM users
            ORDER BY id DESC
        """)

        users = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template("admin_users.html", users=users)

@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@admin_required
def delete_user(user_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "SELECT id FROM users WHERE id=%s",
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:
            flash("User not found!", "error")
            return redirect("/admin/users")

        # Delete user's saved exercises
        cursor.execute("""
            DELETE FROM saved_exercises
            WHERE user_id=%s
        """, (user_id,))

        # Delete running history
        cursor.execute("""
            DELETE FROM running_records
            WHERE user_id=%s
        """, (user_id,))

        # Delete daily goals
        cursor.execute("""
            DELETE FROM daily_goals
            WHERE user_id=%s
        """, (user_id,))

        # Delete user settings
        cursor.execute("""
            DELETE FROM user_settings
            WHERE user_id=%s
        """, (user_id,))

        # Delete recovery requests
        cursor.execute("""
            DELETE FROM password_reset_requests
            WHERE user_id=%s
        """, (user_id,))

        # Finally delete user
        cursor.execute("""
            DELETE FROM users
            WHERE id=%s
        """, (user_id,))

        conn.commit()

        flash("User deleted successfully!", "success")

    except Exception:
        conn.rollback()
        flash("Unable to delete user. Please try again!", "error")

    finally:
        cursor.close()
        conn.close()

    return redirect("/admin/users")

# =====================================
# ADMIN LOGOUT
# =====================================

@app.route("/admin/logout")
@admin_required
def admin_logout():

    session.clear()

    return redirect("/admin/login")


# =====================================
# REGISTER
# =====================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not username or not phone:
            flash("Please fill all required fields!", "error")
            return redirect("/register")

        if password != confirm_password:
            flash("Passwords do not match!", "error")
            return redirect("/register")

        if len(password) < 8:
            flash("Password must contain at least 8 characters!", "error")
            return redirect("/register")

        if not phone.replace("+", "").isdigit() or len(phone) < 10:
            flash("Please enter a valid phone number!", "error")
            return redirect("/register")

        conn = get_user_connection()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                SELECT id FROM users
                WHERE username=%s OR phone=%s
            """, (username, phone))

            if cursor.fetchone():
                flash(
                    "Username or phone number already exists!",
                    "error"
                )
                return redirect("/register")

            hashed_password = generate_password_hash(password)

            cursor.execute("""
                INSERT INTO users
                (full_name, username, phone, password)
                VALUES (%s, %s, %s, %s)
            """, (
                full_name,
                username,
                phone,
                hashed_password
            ))

            conn.commit()

        finally:
            cursor.close()
            conn.close()

        flash("Registration successful! Please login.", "success")

        return redirect("/login")

    return render_template("register.html")


# =====================================
# LOGIN
# =====================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_user_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT * FROM users
                WHERE username=%s
            """, (username,))

            user = cursor.fetchone()

        finally:
            cursor.close()
            conn.close()

        if user and check_password_hash(user["password"], password):

            session.clear()

            session["user_id"] = user["id"]
            session["full_name"] = user["full_name"]

            return redirect("/dashboard")

        flash("Invalid username or password!", "error")
        return redirect("/login")

    return render_template("login.html")


# =====================================
# DASHBOARD
# =====================================

@app.route("/dashboard")
@login_required
def dashboard():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                COALESCE(SUM(rounds), 0) AS total_rounds,
                COALESCE(SUM(rounds * round_distance), 0)
                    AS total_distance
            FROM running_records
            WHERE user_id=%s
            AND is_rest_day=FALSE
        """, (session["user_id"],))

        stats = cursor.fetchone()

        cursor.execute("""
            SELECT DISTINCT running_date
            FROM running_records
            WHERE user_id=%s
            AND is_rest_day=FALSE
            AND rounds > 0
            ORDER BY running_date DESC
        """, (session["user_id"],))

        active_dates = {
            row["running_date"] for row in cursor.fetchall()
        }

    finally:
        cursor.close()
        conn.close()

    today = date.today()

    current_streak = 0
    check_date = today

    if check_date not in active_dates:
        check_date = today - timedelta(days=1)

    while check_date in active_dates:
        current_streak += 1
        check_date -= timedelta(days=1)

    best_streak = 0
    streak = 0
    previous_date = None

    for running_date in sorted(active_dates):

        if (
            previous_date is not None
            and (running_date - previous_date).days == 1
        ):
            streak += 1
        else:
            streak = 1

        best_streak = max(best_streak, streak)
        previous_date = running_date

    stats["total_distance"] = stats["total_distance"] / 1000

    return render_template(
        "dashboard.html",
        name=session["full_name"],
        stats=stats,
        current_streak=current_streak,
        best_streak=best_streak
    )


# =====================================
# EXERCISE LIBRARY
# =====================================

@app.route("/exercises")
def exercises():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT * FROM exercises
            ORDER BY created_at DESC
        """)

        exercise_list = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "exercises.html",
        exercises=exercise_list
    )

@app.route("/admin/exercises")
@admin_required
def admin_exercises():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                exercises.*,
                users.full_name AS uploader_name,
                users.username AS uploader_username
            FROM exercises
            LEFT JOIN users
                ON exercises.uploaded_by = users.id
            ORDER BY exercises.created_at DESC
        """)

        exercises = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "admin_exercises.html",
        exercises=exercises
    )

@app.route("/admin/delete-exercise/<int:exercise_id>", methods=["POST"])
@admin_required
def delete_exercise(exercise_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute(
            "SELECT id FROM exercises WHERE id=%s",
            (exercise_id,)
        )

        exercise = cursor.fetchone()

        if not exercise:
            flash("Exercise not found!", "error")
            return redirect("/admin/exercises")

        # Remove exercise from users' saved collections
        cursor.execute("""
            DELETE FROM saved_exercises
            WHERE exercise_id=%s
        """, (exercise_id,))

        # Delete exercise
        cursor.execute("""
            DELETE FROM exercises
            WHERE id=%s
        """, (exercise_id,))

        conn.commit()

        flash("Exercise deleted successfully!", "success")

    except Exception:
        conn.rollback()
        flash("Unable to delete exercise!", "error")

    finally:
        cursor.close()
        conn.close()

    return redirect("/admin/exercises")

@app.route("/delete-my-exercise/<int:exercise_id>", methods=["POST"])
@login_required
def delete_my_exercise(exercise_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    file_path = None

    try:
        cursor.execute("""
            SELECT media_path
            FROM exercises
            WHERE id=%s AND uploaded_by=%s
        """, (exercise_id, session["user_id"]))

        exercise = cursor.fetchone()

        if not exercise:
            flash("Exercise not found or you are not authorized!", "error")
            return redirect("/exercises")

        file_path = exercise[0]

        cursor.execute("""
            DELETE FROM saved_exercises
            WHERE exercise_id=%s
        """, (exercise_id,))

        cursor.execute("""
            DELETE FROM exercises
            WHERE id=%s AND uploaded_by=%s
        """, (exercise_id, session["user_id"]))

        conn.commit()

        # Delete uploaded media file safely
        if file_path:
            full_path = os.path.realpath(
                os.path.join(app.static_folder, file_path)
            )

            upload_folder = os.path.realpath(UPLOAD_FOLDER)

            if (
                os.path.commonpath([upload_folder, full_path]) == upload_folder
                and os.path.isfile(full_path)
            ):
                os.remove(full_path)

        flash("Your exercise deleted successfully!", "success")

    except Exception:
        conn.rollback()
        flash("Unable to delete exercise!", "error")

    finally:
        cursor.close()
        conn.close()

    return redirect("/exercises")
# =====================================
# UPLOAD EXERCISE
# =====================================

@app.route("/upload-exercise", methods=["GET", "POST"])
@login_required
def upload_exercise():

    if request.method == "POST":

        name = request.form.get("exercise_name", "").strip()
        category = request.form.get("category", "")
        media_type = request.form.get("media_type", "")

        if not name:
            flash("Please enter exercise name!", "error")
            return redirect("/upload-exercise")

        if category not in ["Ground Exercise", "Home Exercise"]:
            flash("Invalid exercise category!", "error")
            return redirect("/upload-exercise")

        media_path = None
        video_link = None
        saved_file_path = None

        if media_type in ["image", "video"]:

            file = request.files.get(media_type)

            if not file or not file.filename:
                flash("Please select a file!", "error")
                return redirect("/upload-exercise")

            original_name = secure_filename(file.filename)

            if not allowed_file(original_name, media_type):
                flash("File type not allowed!", "error")
                return redirect("/upload-exercise")

            extension = original_name.rsplit(".", 1)[1].lower()
            filename = str(uuid.uuid4()) + "." + extension

            saved_file_path = os.path.join(UPLOAD_FOLDER, filename)
            file.save(saved_file_path)

            media_path = "uploads/" + filename

        elif media_type == "link":

            video_link = request.form.get("video_link", "").strip()
            parsed_link = urlparse(video_link)

            if (
                parsed_link.scheme not in ["http", "https"]
                or not parsed_link.netloc
            ):
                flash("Please enter a valid video link!", "error")
                return redirect("/upload-exercise")

        else:
            flash("Invalid media type!", "error")
            return redirect("/upload-exercise")

        conn = get_user_connection()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO exercises
                (exercise_name, category, media_type, media_path,
                 video_link, uploaded_by)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                name,
                category,
                media_type,
                media_path,
                video_link,
                session["user_id"]
            ))

            conn.commit()

        except Exception:
            conn.rollback()

            if saved_file_path and os.path.exists(saved_file_path):
                os.remove(saved_file_path)

            raise

        finally:
            cursor.close()
            conn.close()

        flash("Exercise uploaded successfully!", "success")
        return redirect("/exercises")

    return render_template("upload_exercise.html")

# =====================================
# SAVE EXERCISE
# =====================================

@app.route("/save-exercise/<int:exercise_id>", methods=["POST"])
@login_required
def save_exercise(exercise_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT IGNORE INTO saved_exercises
            (user_id, exercise_id)
            SELECT %s, id
            FROM exercises
            WHERE id=%s
        """, (session["user_id"], exercise_id))

        if cursor.rowcount > 0:
            flash("Exercise saved successfully! ⭐", "success")
        else:
            cursor.execute(
                "SELECT id FROM exercises WHERE id=%s",
                (exercise_id,)
            )

            exercise = cursor.fetchone()

            if exercise:
                flash("Exercise is already in your collection!", "error")
            else:
                flash("Exercise not found!", "error")

        conn.commit()

    except Exception:
        conn.rollback()
        flash("Unable to save exercise. Please try again!", "error")

    finally:
        cursor.close()
        conn.close()

    return redirect("/exercises")

# =====================================
# MY EXERCISES
# =====================================

@app.route("/my-exercises")
@login_required
def my_exercises():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT exercises.*
            FROM exercises
            INNER JOIN saved_exercises
            ON exercises.id = saved_exercises.exercise_id
            WHERE saved_exercises.user_id=%s
            ORDER BY saved_exercises.id DESC
        """, (session["user_id"],))

        exercise_list = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "my_exercises.html",
        exercises=exercise_list
    )


# =====================================
# REMOVE SAVED EXERCISE
# =====================================

@app.route("/remove-exercise/<int:exercise_id>", methods=["POST"])
@login_required
def remove_exercise(exercise_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            DELETE FROM saved_exercises
            WHERE user_id=%s AND exercise_id=%s
        """, (session["user_id"], exercise_id))

        if cursor.rowcount > 0:
            flash("Exercise removed from your collection!", "success")
        else:
            flash("Exercise was not found in your collection!", "error")

        conn.commit()

    except Exception:
        conn.rollback()
        flash("Unable to remove exercise!", "error")

    finally:
        cursor.close()
        conn.close()

    return redirect("/my-exercises")


# =====================================
# RUNNING TRACKER
# =====================================

@app.route("/running", methods=["GET", "POST"])
@login_required
def running():

    if request.method == "POST":

        running_date = request.form.get("running_date")
        is_rest_day = 1 if request.form.get("is_rest_day") else 0

        try:
            rounds = (
                0 if is_rest_day
                else int(request.form.get("rounds", 0))
            )

            round_distance = int(
                request.form.get("round_distance", 400)
            )

        except (ValueError, TypeError):
            flash("Please enter valid running details!", "error")
            return redirect("/running")

        running_time = (
            None if is_rest_day
            else request.form.get("running_time") or None
        )

        if (
            not valid_date(running_date)
            or rounds < 0
            or round_distance < 1
            or not valid_time(running_time)
        ):
            flash("Invalid running details!", "error")
            return redirect("/running")

        conn = get_user_connection()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO running_records
                (user_id, running_date, rounds, round_distance,
                 running_time, is_rest_day)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (
                session["user_id"],
                running_date,
                rounds,
                round_distance,
                running_time,
                is_rest_day
            ))

            conn.commit()

        finally:
            cursor.close()
            conn.close()

        flash("Running record saved successfully!", "success")
        return redirect("/history")

    return render_template("running.html")


# =====================================
# RUNNING HISTORY
# =====================================

@app.route("/history")
@login_required
def history():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT *
            FROM running_records
            WHERE user_id=%s
            ORDER BY running_date DESC, id DESC
        """, (session["user_id"],))

        records = cursor.fetchall()

        cursor.execute("""
            SELECT
                COALESCE(SUM(
                    CASE WHEN is_rest_day=FALSE THEN rounds ELSE 0 END
                ), 0) AS total_rounds,

                COALESCE(SUM(
                    CASE WHEN is_rest_day=FALSE
                    THEN rounds * round_distance ELSE 0 END
                ), 0) / 1000 AS total_distance,

                COUNT(DISTINCT CASE
                    WHEN is_rest_day=FALSE AND rounds > 0
                    THEN running_date
                END) AS active_days

            FROM running_records
            WHERE user_id=%s
        """, (session["user_id"],))

        summary = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "history.html",
        records=records,
        total_rounds=summary["total_rounds"],
        total_distance=summary["total_distance"],
        active_days=summary["active_days"]
    )


# =====================================
# EDIT RUNNING RECORD
# =====================================

@app.route("/edit-running/<int:record_id>", methods=["GET", "POST"])
@login_required
def edit_running(record_id):

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    if request.method == "POST":

        running_date = request.form.get("running_date")
        is_rest_day = 1 if request.form.get("is_rest_day") else 0

        try:
            rounds = (
                0 if is_rest_day
                else int(request.form.get("rounds", 0))
            )

            round_distance = int(
                request.form.get("round_distance", 400)
            )

        except (ValueError, TypeError):
            cursor.close()
            conn.close()

            flash("Please enter valid running details!", "error")
            return redirect("/history")

        running_time = (
            None if is_rest_day
            else request.form.get("running_time") or None
        )

        if (
            not valid_date(running_date)
            or rounds < 0
            or round_distance < 1
            or not valid_time(running_time)
        ):
            cursor.close()
            conn.close()

            flash("Invalid running details!", "error")
            return redirect("/history")

        try:
            cursor.execute("""
                UPDATE running_records
                SET running_date=%s,
                    rounds=%s,
                    round_distance=%s,
                    running_time=%s,
                    is_rest_day=%s
                WHERE id=%s AND user_id=%s
            """, (
                running_date,
                rounds,
                round_distance,
                running_time,
                is_rest_day,
                record_id,
                session["user_id"]
            ))

            conn.commit()

        finally:
            cursor.close()
            conn.close()

        flash("Running record updated successfully!", "success")
        return redirect("/history")

    try:
        cursor.execute("""
            SELECT *
            FROM running_records
            WHERE id=%s AND user_id=%s
        """, (record_id, session["user_id"]))

        record = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    if not record:
        return "Running record not found!", 404

    return render_template("edit_running.html", record=record)


# =====================================
# DELETE RUNNING RECORD
# =====================================

@app.route("/delete-running/<int:record_id>", methods=["POST"])
@login_required
def delete_running(record_id):

    conn = get_user_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            DELETE FROM running_records
            WHERE id=%s AND user_id=%s
        """, (record_id, session["user_id"]))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    flash("Running record deleted successfully!", "success")
    return redirect("/history")


# =====================================
# DAILY GOALS
# =====================================

@app.route("/goals", methods=["GET", "POST"])
@login_required
def goals():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        if request.method == "POST":

            try:
                running_goal = float(
                    request.form.get("running_goal", "")
                )

                exercise_goal = int(
                    request.form.get("exercise_goal", "")
                )

            except (ValueError, TypeError):
                flash("Please enter valid goals!", "error")
                return redirect("/goals")

            if (
                running_goal < 0
                or exercise_goal < 0
                or running_goal > 9999
                or exercise_goal > 999999
            ):
                flash("Please enter reasonable goal values!", "error")
                return redirect("/goals")

            cursor.execute("""
                INSERT INTO daily_goals
                (user_id, running_goal, exercise_goal)
                VALUES (%s, %s, %s)
                ON DUPLICATE KEY UPDATE
                running_goal=VALUES(running_goal),
                exercise_goal=VALUES(exercise_goal)
            """, (
                session["user_id"],
                running_goal,
                exercise_goal
            ))

            conn.commit()

        cursor.execute("""
            SELECT *
            FROM daily_goals
            WHERE user_id=%s
        """, (session["user_id"],))

        goals_data = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    if not goals_data:
        goals_data = {
            "running_goal": 2,
            "exercise_goal": 30
        }

    return render_template(
        "goals.html",
        running_goal=goals_data["running_goal"],
        exercise_goal=goals_data["exercise_goal"]
    )


# =====================================
# SETTINGS
# =====================================

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():

    conn = get_user_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        if request.method == "POST":

            try:
                round_distance = int(
                    request.form.get("round_distance", "")
                )

            except (ValueError, TypeError):
                flash("Please enter a valid distance!", "error")
                return redirect("/settings")

            if round_distance < 1 or round_distance > 100000:
                flash("Please enter a valid distance!", "error")
                return redirect("/settings")

            cursor.execute("""
                INSERT INTO user_settings
                (user_id, round_distance)
                VALUES (%s, %s)
                ON DUPLICATE KEY UPDATE
                round_distance=VALUES(round_distance)
            """, (session["user_id"], round_distance))

            conn.commit()

        cursor.execute("""
            SELECT round_distance
            FROM user_settings
            WHERE user_id=%s
        """, (session["user_id"],))

        setting = cursor.fetchone()

        cursor.execute("""
            SELECT full_name, username, phone
            FROM users
            WHERE id=%s
        """, (session["user_id"],))

        user = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    round_distance = (
        setting["round_distance"] if setting else 400
    )

    return render_template(
        "settings.html",
        round_distance=round_distance,
        full_name=user["full_name"],
        username=user["username"],
        phone=user["phone"]
    )


# =====================================
# CHANGE PASSWORD
# =====================================

@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():

    if request.method == "POST":

        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if new_password != confirm_password:
            flash("New passwords do not match!", "error")
            return redirect("/change-password")

        if len(new_password) < 8:
            flash(
                "Password must contain at least 8 characters!",
                "error"
            )
            return redirect("/change-password")

        conn = get_user_connection()
        cursor = conn.cursor()

        try:
            cursor.execute("""
                SELECT password
                FROM users
                WHERE id=%s
            """, (session["user_id"],))

            user = cursor.fetchone()

            if (
                not user
                or not check_password_hash(user[0], current_password)
            ):
                flash("Current password is incorrect!", "error")
                return redirect("/change-password")

            hashed_password = generate_password_hash(new_password)

            cursor.execute("""
                UPDATE users
                SET password=%s
                WHERE id=%s
            """, (hashed_password, session["user_id"]))

            conn.commit()

        finally:
            cursor.close()
            conn.close()

        flash("Password changed successfully!", "success")
        return redirect("/change-password")

    return render_template("change_password.html")


# =====================================
# USER LOGOUT
# =====================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect("/login")


# =====================================
# ERROR HANDLERS
# =====================================

@app.errorhandler(413)
def file_too_large(error):
    flash("File is too large. Maximum upload size is 100 MB.", "error")
    return redirect("/upload-exercise")


# =====================================
# RUN APPLICATION
# =====================================

if __name__ == "__main__":
    app.run(debug=True)