from flask import Flask, render_template, url_for, request, redirect, flash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
import sqlite3
from uuid import uuid4

app = Flask(__name__)
app.secret_key ="tajny_klucz"

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

DATABASE = './database.db'

class User(UserMixin):
    def __init__(self, id, password, username):
        self.id = id
        self.password = password
        self.username = username

@login_manager.user_loader
def user_loader(userid):
    return getUser(id=userid)

def getUser(id=None, username=None):
    if id is None and username is not None:
        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            sql.execute('SELECT id, password FROM users WHERE login=(?)', (username,))
            row = sql.fetchone()
            if row:
                id, password = row
            else:
                return None

            return User(id, password, username)
        except:
            return None
        finally:
            db.close()
    elif username is None and id is not None:
        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            sql.execute('SELECT login, password FROM users WHERE id=(?)', (id,))
            row = sql.fetchone()
            if row:
                username, password = row
            else:
                return None

            return User(id, password, username)
        except:
            return None
        finally:
            db.close()
    else:
        return None

@app.route('/', methods=['POST', 'GET'])
def login():
    if request.method == 'POST':
        login = request.form['login']
        password = request.form['password']
        
        user = getUser(username=login)
        if user is not None and user.password == password:
            print(login_user(user))
            return redirect('/main')
        else:
            flash("Błędne dane!", "error")
            return render_template('index.html')
    else:
        return render_template('index.html')

@app.route('/register', methods=['POST', 'GET'])
def register():
    error=None
    if request.method == 'POST':
        mail = request.form.get('mail')
        login = request.form.get('login')
        password = request.form.get('password')
        retypedPassword = request.form.get('retype-password')

        if not mail:
            error = "Nie podano maila!"
        elif not login:
            error= "Nie podano loginu!"
        elif not password:
            error = "Nie podano hasła!"
        elif password != retypedPassword:
            error = "Hasło się nie zgadza"

        if error:
            return render_template('register.html', error=error)

        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            sql.execute('INSERT INTO users (id, mail, login, password) VALUES (?,?,?,?)',(str(uuid4()),mail, login, password))
            db.commit()
            flash("Rejestracja przebiegła pomyślnie", "success")
            return redirect('/')
        except sqlite3.IntegrityError as e:
            db.rollback()
            if 'users.login' in str(e):
                error = "Login już istnieje"
            elif 'users.mail' in str(e):
                error = "Mail już istnieje"
            return render_template('register.html', error=error)
        finally:
            db.close()
        
    else:
        return render_template('register.html')
    
@app.route('/logout')
def logout():
    logout_user()
    return redirect('/')

@app.route('/main')
@login_required
def main():
    return render_template('main.html')

if __name__ == "__main__":
    print("Initing database...")
    db = sqlite3.connect(DATABASE)
    sql = db.cursor()
    sql.execute('DROP TABLE IF EXISTS users')
    sql.execute('CREATE TABLE users (id NVARCHAR(36) PRIMARY KEY NOT NULL, mail NVARCHAR(256) UNIQUE NOT NULL, login NVARCHAR(30) UNIQUE NOT NULL, password NVARCHAR(64) NOT NULL)')
    db.commit()

    app.run(debug=True)

