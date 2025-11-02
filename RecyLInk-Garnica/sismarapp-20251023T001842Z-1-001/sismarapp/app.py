from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

# -----------------------------
# Flask Configuration
# -----------------------------
app = Flask(__name__)
app.secret_key = "recyLinkSecretKey"
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///recyLink.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# -----------------------------
# Database Models
# -----------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    requests = db.relationship('PickupRequest', backref='owner_user', lazy=True)

class PickupRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    waste_type = db.Column(db.String(100))
    location = db.Column(db.String(200))
    description = db.Column(db.Text)
    status = db.Column(db.String(20), default="Pending")
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

class Schedule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    date = db.Column(db.String(100), nullable=False)
    time = db.Column(db.String(100), nullable=False)
    location = db.Column(db.String(200), nullable=False)

# -----------------------------
# Helpers
# -----------------------------
def current_user():
    if 'username' in session:
        return User.query.filter_by(username=session['username']).first()
    return None

def create_default_admin():
    """Create a default admin if none exists."""
    admin = User.query.filter_by(username='admin').first()
    if not admin:
        admin = User(
            username='admin',
            email='admin@recyLink.com',
            password=generate_password_hash('admin123'),
            role='admin'
        )
        db.session.add(admin)
        db.session.commit()
        print("✅ Default admin created (username: admin, password: admin123)")
    else:
        # ensure password is hashed if not
        if not admin.password.startswith('pbkdf2:'):
            admin.password = generate_password_hash('admin123')
            db.session.commit()
            print("🔒 Admin password rehashed for security.")

def role_required(role):
    """Restrict access to specific user roles."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            user_role = session.get('role')
            if 'username' not in session or user_role != role:
                flash("Access denied. Please log in with the correct role.", "error")
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return wrapped
    return decorator

# -----------------------------
# Routes
# -----------------------------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        flash("Your message has been sent! We’ll get back to you soon.", "success")
        return redirect(url_for('contact'))
    return render_template('contact.html')

# ---- Authentication ----
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password'].strip()
        role = request.form['role']

        if not all([username, email, password, role]):
            flash("All fields are required.", "error")
            return redirect(url_for('signup'))

        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()
        if existing_user:
            flash("Username or email already exists.", "error")
            return redirect(url_for('signup'))

        hashed_pw = generate_password_hash(password)
        user = User(username=username, email=email, password=hashed_pw, role=role)
        db.session.add(user)
        db.session.commit()

        flash("Account created successfully! You can now log in.", "success")
        return redirect(url_for('login'))

    return render_template('signup.html', auth_page=True)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        selected_role = request.form['role']

        user = User.query.filter_by(username=username).first()

        if not user or not check_password_hash(user.password, password):
            flash("Invalid username or password.", "error")
            return redirect(url_for('login'))

        # Fix: Only allow login if selected role matches actual role
        if selected_role != user.role:
            flash(f"You selected {selected_role}, but your account is a {user.role}. Redirecting...", "info")

        # Set session data
        session['username'] = user.username
        session['role'] = user.role

        flash(f"Welcome back, {user.username}!", "success")

        # Redirect based on actual user role
        if user.role == 'admin':
            return redirect(url_for('dashboard_admin'))
        elif user.role == 'collector':
            return redirect(url_for('dashboard_collector'))
        elif user.role == 'resident':
            return redirect(url_for('dashboard_resident'))
        else:
            flash("Unknown role detected.", "error")
            return redirect(url_for('login'))

    return render_template('login.html', auth_page=True)

@app.route('/logout')
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for('index'))

# ---- Resident ----
@app.route('/dashboard/resident')
@role_required('resident')
def dashboard_resident():
    user = current_user()
    user_requests = PickupRequest.query.filter_by(owner_id=user.id).all()
    schedules = Schedule.query.all()
    return render_template('dashboard_resident.html', pickups=user_requests, schedules=schedules)

@app.route('/request', methods=['GET', 'POST'])
@role_required('resident')
def request_pickup():
    if request.method == 'POST':
        waste_type = request.form['waste_type']
        location = request.form['location']
        description = request.form['description']
        owner = current_user()

        new_request = PickupRequest(
            waste_type=waste_type,
            location=location,
            description=description,
            owner_user=owner
        )
        db.session.add(new_request)
        db.session.commit()

        flash("Pickup request submitted successfully!", "success")
        return redirect(url_for('dashboard_resident'))

    return render_template('request_form.html')

# ---- Collector ----
@app.route('/dashboard/collector')
@role_required('collector')
def dashboard_collector():
    all_requests = PickupRequest.query.order_by(PickupRequest.status.asc()).all()
    schedules = Schedule.query.all()
    return render_template('dashboard_collector.html', requests=all_requests, schedules=schedules)


@app.route('/update/<int:request_id>', methods=['POST'])
@role_required('collector')
def update_request(request_id):
    req = PickupRequest.query.get_or_404(request_id)
    req.status = "Completed"
    db.session.commit()
    flash(f"Request #{request_id} marked as completed.", "success")
    return redirect(url_for('dashboard_collector'))

# ---- Admin ----
@app.route('/dashboard/admin')
@role_required('admin')
def dashboard_admin():
    total = PickupRequest.query.count()
    completed = PickupRequest.query.filter_by(status="Completed").count()
    pending = total - completed
    all_requests = PickupRequest.query.all()
    schedules = Schedule.query.all()

    return render_template(
        'dashboard_admin.html',
        total=total,
        completed=completed,
        pending=pending,
        requests=all_requests,
        schedules=schedules
    )

# ---- Admin: Register Collector ----
@app.route('/register_collector', methods=['POST'])
@role_required('admin')
def register_collector():
    username = request.form['username']
    email = request.form['email']
    password = request.form['password']

    existing = User.query.filter(
        (User.username == username) | (User.email == email)
    ).first()
    if existing:
        flash("Collector already exists.", "error")
        return redirect(url_for('dashboard_admin'))

    hashed_pw = generate_password_hash(password)
    new_collector = User(
        username=username,
        email=email,
        password=hashed_pw,
        role='collector'
    )

    db.session.add(new_collector)
    db.session.commit()

    flash(f"Collector '{username}' added successfully!", "success")
    return redirect(url_for('dashboard_admin'))

# ---- Admin: Post Collection Schedule ----
@app.route('/post_schedule', methods=['POST'])
@role_required('admin')
def post_schedule():
    date = request.form['date']
    time = request.form['time']
    location = request.form['location']

    new_schedule = Schedule(date=date, time=time, location=location)
    db.session.add(new_schedule)
    db.session.commit()

    flash("Collection schedule posted successfully!", "success")
    return redirect(url_for('dashboard_admin'))

# -----------------------------
# Main
# -----------------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        create_default_admin()
    app.run(debug=True)
