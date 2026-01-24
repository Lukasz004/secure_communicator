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
    
def getAllMessages(username):
    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        sql.execute('SELECT sender, msg, id, read FROM messages WHERE reciever=(?)',(username,))
        rows = sql.fetchall()
        return rows
    except:
        return None
    finally:
        db.close()

@app.route('/markAsRead', methods=["POST"])
@login_required
def markAsRead():
    data = request.get_json()
    msgID = data.get('id')

    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        sql.execute('SELECT reciever FROM messages WHERE id=(?)',(msgID,))
        (reciever,) = sql.fetchone()

        print(reciever, current_user.username)
        if reciever == current_user.username:
            sql.execute('UPDATE messages SET read=1 WHERE id=(?)', (msgID,))
            db.commit()
        else:
            return "Brak dostępu", 403
    except:
        return "Nie odznaczono wiadomości", 500
    finally:
        db.close()
    
    return "Odznaczono wiadomość", 200

@app.route('/delete', methods=["POST"])
@login_required
def delete():
    data = request.get_json()
    msgID = data.get('id')

    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        sql.execute('SELECT reciever FROM messages WHERE id=(?)',(msgID,))
        (reciever,) = sql.fetchone()

        print(reciever, current_user.username)
        if reciever == current_user.username:
            sql.execute('DELETE FROM messages WHERE id=(?)', (msgID,))
            db.commit()
        else:
            return "Brak dostępu", 403
    except Exception as e:
        print(e)
        return "Nie usunieto wiadomości", 500
    finally:
        db.close()
    
    return "Usunieto wiadomość", 200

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

@app.route('/main', methods=["GET", "POST"])
@login_required
def main():
    return render_template('main.html', messages=getAllMessages(current_user.username))

@app.route('/send', methods=["POST", "GET"])
@login_required
def send():
    if request.method == "POST":
        sender = current_user.username
        recievers = request.form["sender"]
        msg = request.form["message-input"]
        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            for reciever in recievers.split(","):
                sql.execute("INSERT INTO messages (sender, reciever, msg) VALUES (?,?,?)",(sender, reciever, msg))
            db.commit()
            return redirect('/main')
        except:
            return render_template('send.html')
        finally:
            db.close()
    else:
        return render_template('send.html')

if __name__ == "__main__":
    print("Initing database...")
    db = sqlite3.connect(DATABASE)
    sql = db.cursor()
    sql.execute('DROP TABLE IF EXISTS users')
    sql.execute('CREATE TABLE users (id NVARCHAR(36) PRIMARY KEY NOT NULL, mail NVARCHAR(256) UNIQUE NOT NULL, login NVARCHAR(30) UNIQUE NOT NULL, password NVARCHAR(64) NOT NULL)')
    sql.execute('DROP TABLE IF EXISTS messages')
    sql.execute('CREATE TABLE messages (id INTEGER PRIMARY KEY, sender NVARCHAR(30), reciever NVARCHAR(30), msg TEXT, read INT CHECK(read IN (0,1)))')
    db.commit()

    app.run(debug=True)

