import express from 'express';
import cors from 'cors';
import pg from 'pg';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const { Pool } = pg;

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  host: 'localhost',
  user: 'carl_andrade13',
  password: '',
  database: 'softjobs',
  allowExitOnIdle: true
});

const LLAVE_SECRETA = "azucar_flores_y_muchos_colores";

const reportarConsulta = async (req, res, next) => {
  console.log(`Consulta recibida: ${req.method} ${req.url}`);
  next();
};

const verificarToken = (req, res, next) => {
    const bearerHeader = req.header("Authorization");
    if (!bearerHeader) {
        return res.status(401).json({ message: "No enviaste el Token" });
    }
    try {
        const token = bearerHeader.split(" ")[1];
        const decoded = jwt.verify(token, LLAVE_SECRETA);
        req.email = decoded.email;
        next();
    } catch (error) {
        return res.status(401).json({ message: "Token invalido" });
    }
};

app.listen(3000, () => {
  console.log('Servidor encendido en http://localhost:3000');
});

app.post("/usuarios", reportarConsulta, async (req, res) => {
    try {
        const { email, password, rol, lenguage } = req.body;
        const passwordEncriptada = bcrypt.hashSync(password);
        const consulta = "INSERT INTO usuarios values (DEFAULT, $1, $2, $3, $4)";
        const values = [email, passwordEncriptada, rol, lenguage];
        await pool.query(consulta, values);
        res.status(201).send("Usuario creado");
    } catch (error) {
        console.log(error);
        res.status(500).send("Error al registrar");
    }
});

app.post("/login", reportarConsulta, async (req, res) => {
    try {
        const { email, password } = req.body;
        const consulta = "SELECT * FROM usuarios WHERE email = $1";
        const values = [email];
        const { rows: [usuario] } = await pool.query(consulta, values);

        if (!usuario) {
            return res.status(404).json({ message: "Usuario no encontrado" });
        }
        
        const passwordEsCorrecta = bcrypt.compareSync(password, usuario.password);
        if (!passwordEsCorrecta) {
            return res.status(401).json({ message: "Contrasena incorrecta" });
        }

        const token = jwt.sign({ email }, LLAVE_SECRETA);
        res.json({ token }); 
} catch (error) {
        console.log(error);
        res.status(500).json({ message: "Error del servidor: " + error.code });
    }
});

app.get("/usuarios", reportarConsulta, verificarToken, async (req, res) => {
    try {
        const consulta = "SELECT * FROM usuarios WHERE email = $1";
        const values = [req.email];
        const { rows: [usuario] } = await pool.query(consulta, values);
        res.json([usuario]); 
    } catch (error) {
        console.log(error);
        res.status(500).send("Error al obtener datos");
    }
});