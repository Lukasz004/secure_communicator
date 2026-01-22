from flask import Flask, render_template, url_for, request, redirect
import sqlite3

app = Flask(__name__)

DATABASE = './database.db'

@app.route('/', methods=['POST', 'GET'])
def login():
    if request.method == 'POST':
        login = request.form['login']
        password = request.form['password']
        return login+' '+password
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
            sql.execute('INSERT INTO users (mail, login, password) VALUES (?,?,?)',(mail, login, password))
            db.commit()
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

def verifyUser(login, password):
    try:
        db = sqlite3.connect(DATABASE)
        sql = db.cursor()
        
    except:
        return False

if __name__ == "__main__":
    print("Initing database...")
    db = sqlite3.connect(DATABASE)
    sql = db.cursor()
    sql.execute('DROP TABLE IF EXISTS users')
    sql.execute('CREATE TABLE users (mail NVARCHAR(256) UNIQUE NOT NULL, login NVARCHAR(30) UNIQUE NOT NULL, password NVARCHAR(64) NOT NULL)')
    db.commit()

    app.run(debug=True)

