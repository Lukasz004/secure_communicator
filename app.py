from flask import Flask, render_template, url_for, request, redirect, flash, send_file
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
import sqlite3
import json
import io
from base64 import b64encode, b64decode
from uuid import uuid4
from argon2 import PasswordHasher

app = Flask(__name__)
app.secret_key ="tajny_klucz"

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

DATABASE = './database.db'

ph = PasswordHasher()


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

        if reciever == current_user.username:
            sql.execute('DELETE FROM messages WHERE id=(?)', (msgID,))
            db.commit()
        else:
            return "Brak dostępu", 403
    except:
        return "Nie usunieto wiadomości", 500
    finally:
        db.close()
    
    return "Usunieto wiadomość", 200

@app.route('/', methods=['POST', 'GET'])
def login():
    if request.method == 'POST':
        data = request.get_json()
        login = data.get('login')
        password = data.get('password')
        salt = data.get('salt')

        hashedPassword = hashPassword(password, salt)
        
        user = getUser(username=login)
        if user is not None and user.password == hashedPassword:
            login_user(user)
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
        data = request.get_json()
        mail = data.get('mail')
        login = data.get('login')
        password = data.get('password')
        salt = data.get('salt')

        if not mail:
            error = "Nie podano maila!"
        elif not login:
            error= "Nie podano loginu!"
        elif not password:
            error = "Nie podano hasła!"

        if error:
            return render_template('register.html', error=error)

        hashedPassword = hashPassword(password, salt)
        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            sql.execute('INSERT INTO users (id, mail, login, password, salt) VALUES (?,?,?,?,?)',(str(uuid4()),mail, login, hashedPassword, salt))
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
    
def hashPassword(password, salt):
    #16 bytes pepper was created using token_urlsafe function from secrets lib
    pepper = '1J4wbLPp_1rqRC17044SBA'
    hash = ph.hash(password=password+pepper, salt=b64decode(salt))
    return hash

@app.route('/getsalt/<login>')
def getSalt(login):
    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        sql.execute('SELECT salt FROM users WHERE login=(?)', (login,))
        salt = sql.fetchone()
        return {"salt":salt}
    except:
        return "Nie można pobrać soli", 500
    finally:
        db.close()
    
@app.route('/logout')
def logout():
    logout_user()
    return redirect('/')

@app.route('/main', methods=["GET"])
@login_required
def main():
    username = current_user.username
    rows = getAllMessages(username)

    fileNames = getFileNames(rows)

    rows = [list(row) for row in rows]
    for row in rows:
        msg = json.loads(row[1])["msg"]
        row[1] = msg
    return render_template('main.html', messages=rows, fileNames=fileNames)

def getFileNames(rows):
    fileNames = []
    for row in rows:
        filesInMsg = []
        files = json.loads(row[1])["files"]
        for file in files:
            filesInMsg.append(file["filename"])
        fileNames.append((filesInMsg, row[2]))
    
    return fileNames
        
@app.route('/download/<int:msgID>/<filename>')
@login_required
def download(msgID, filename):
    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        sql.execute('SELECT reciever, msg FROM messages WHERE id=(?)', (msgID,))
        reciever, msgjson = sql.fetchone()
        if reciever == current_user.username:
            msgjson = json.loads(msgjson)
            file = next((f["data"] for f in msgjson["files"] if f["filename"] == filename))
            file = b64decode(file)
            return send_file(
                io.BytesIO(file),
                mimetype=next((f["content_type"] for f in msgjson["files"] if f["filename"] == filename)),
                as_attachment=True,
                download_name=filename
            )
        else:
            return "Nie mozna pobrac pliku", 500
    except:
        return "Nie mozna pobrac pliku", 500
    finally:
        db.close()

@app.route('/send', methods=["POST", "GET"])
@login_required
def send():
    if request.method == "POST":
        sender = current_user.username
        recievers = request.form["sender"]
        msg = request.form["message-input"]
        files = request.files.getlist('upload-files')

        json_to_db = packIntoJSON(msg, files)

        try:
            db = sqlite3.connect(DATABASE)
            sql = db.cursor()
            for reciever in recievers.split(","):
                sql.execute("INSERT INTO messages (sender, reciever, msg) VALUES (?,?,?)",(sender, reciever, json_to_db))
            db.commit()
            return redirect('/main')
        except:
            return render_template('send.html')
        finally:
            db.close()
    else:
        return render_template('send.html')

def packIntoJSON(msg, files):
    filesDB = []

    for file in files:
        if file.filename == '':
            continue
        fileBytes = file.read()
        fileb64 = b64encode(fileBytes).decode('utf-8')
        filesDB.append({
            "filename": file.filename,
            "content_type": file.content_type,
            "data": fileb64
        })
    
    return json.dumps({
        "msg": msg,
        "files": filesDB
    })



if __name__ == "__main__":
    print("Initing database...")
    db = sqlite3.connect(DATABASE)
    sql = db.cursor()
    sql.execute('DROP TABLE IF EXISTS users')
    sql.execute('CREATE TABLE users (id NVARCHAR(36) PRIMARY KEY NOT NULL, mail NVARCHAR(256) UNIQUE NOT NULL, login NVARCHAR(30) UNIQUE NOT NULL, password NVARCHAR(64) NOT NULL, salt text)')
    sql.execute('DROP TABLE IF EXISTS messages')
    sql.execute('CREATE TABLE messages (id INTEGER PRIMARY KEY, sender NVARCHAR(30), reciever NVARCHAR(30), msg TEXT, read INT CHECK(read IN (0,1)))')
    sql.execute('DROP TABLE IF EXISTS keys')
    sql.execute
    db.commit()

    app.run(debug=True)

