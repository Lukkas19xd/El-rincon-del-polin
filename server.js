const express = require('express');
const session = require('express-session');
const path = require('path');
const bcrypt = require('bcrypt');
const db = require('./db');
const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: 'clave_secreta_del_rincon_del_polin',
    resave: false,
    saveUninitialized: true,
    cookie: { maxAge: 3600000 }
}));

app.use(express.static(path.join(__dirname, 'public')));

// 1. RAÍZ: BIENVENIDA
app.get('/', (req, res) => { res.sendFile(path.join(__dirname, 'bienvenida.html')); });

// 2. VER LOGIN Y REGISTRO
app.get('/login', (req, res) => { res.sendFile(path.join(__dirname, 'login.html')); });

app.post('/registro', async (req, res) => {
    const { razon_social, rut, nombre_contacto, telefono, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await db.query(
            'INSERT INTO empresas (razon_social, rut, nombre_contacto, telefono, email, password) VALUES (?, ?, ?, ?, ?, ?)',
            [razon_social, rut, nombre_contacto, telefono, email, hashedPassword]
        );
        res.send(`<script>alert('Empresa registrada con éxito.'); window.location.href = '/login';</script>`);
    } catch (error) {
        console.error(error);
        res.send(`<script>alert('Error al registrar.'); window.history.back();</script>`);
    }
});

// 3. LOGIN CON DETECCIÓN DE TU ROL DE ADMIN
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        // REGLA DE ORO: Si eres tú, te asignamos el rol 'admin' de inmediato
        if (email === 'admin@elrincondelpolin.cl' && password === 'admin123') {
            req.session.usuario = { 
                id: 0, 
                email: email, 
                razon_social: 'Administrador Central', 
                rol: 'admin' 
            };
            return res.redirect('/');
        }

        // Si no eres tú, buscamos en la base de datos a ver si es una empresa cliente
        const [rows] = await db.query('SELECT * FROM empresas WHERE email = ?', [email]);
        if (rows.length > 0) {
            const usuario = rows[0];
            const contraseñaCorrecta = await bcrypt.compare(password, usuario.password);
            if (contraseñaCorrecta) {
                req.session.usuario = { ...usuario, rol: 'cliente' }; // Rol cliente común
                return res.redirect('/');
            }
        }
        res.send(`<script>alert('Credenciales incorrectas.'); window.history.back();</script>`);
    } catch (error) {
        console.error(error);
        res.status(500).send('Error en servidor');
    }
});

// 4. CATÁLOGO
app.get('/catalogo', (req, res) => { res.sendFile(path.join(__dirname, 'catalogo.html')); });

// 5. CHECKOUT
app.get('/checkout', (req, res) => {
    if (!req.session.usuario) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'checkout.html'));
});

app.post('/confirmar-pedido', async (req, res) => {
    if (!req.session.usuario) return res.redirect('/login');
    const { fechaRetiro, horaRetiro } = req.body;
    try {
        await db.query(
            'INSERT INTO pedidos (empresa_id, medida, impregnado, precio_unitario, fecha_retiro, hora_retiro) VALUES (?, ?, ?, ?, ?, ?)',
            [req.session.usuario.id, '4" a 5" x 2.44 metros', 'si', 6075, fechaRetiro, horaRetiro]
        );
        res.send(`
            <script>
                alert('Pedido confirmado con éxito.');
                window.location.href = '/';
            </script>
        `);
    } catch (error) {
        console.error(error);
        res.status(500).send('Error al registrar');
    }
});

// ====================================================
// 🚨 PROTECCIÓN DE LA RUTA ADMIN (SOLO PARA TU PERFIL)
// ====================================================
app.get('/admin', (req, res) => {
    // Si no ha iniciado sesión OR su rol no es 'admin', lo pateamos hacia afuera
    if (!req.session.usuario || req.session.usuario.rol !== 'admin') {
        return res.send(`
            <script>
                alert('Acceso denegado: Esta zona está reservada únicamente para el Administrador.');
                window.location.href = '/';
            </script>
        `);
    }
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// Proteger también las APIs internas que jalan los datos
app.get('/api/admin/pedidos', async (req, res) => {
    if (!req.session.usuario || req.session.usuario.rol !== 'admin') return res.status(403).json([]);
    try {
        const [rows] = await db.query(`
            SELECT p.id AS pedido_id, e.razon_social, p.medida, p.impregnado, p.fecha_retiro, p.hora_retiro 
            FROM pedidos p 
            JOIN empresas e ON p.empresa_id = e.id 
            ORDER BY p.fecha_retiro ASC
        `);
        res.json(rows);
    } catch (error) { res.status(500).json([]); }
});

app.get('/api/admin/empresas', async (req, res) => {
    if (!req.session.usuario || req.session.usuario.rol !== 'admin') return res.status(403).json([]);
    try {
        const [rows] = await db.query('SELECT id, razon_social, rut, nombre_contacto, telefono, email FROM empresas ORDER BY id DESC');
        res.json(rows);
    } catch (error) { res.status(500).json([]); }
});

// API DE SESIÓN ENRIQUECIDA (Le cuenta al HTML qué rol tienes)
app.get('/api/sesion-activa', (req, res) => {
    if (req.session.usuario) { 
        res.json({ 
            logueado: true, 
            email: req.session.usuario.email, 
            rol: req.session.usuario.role || req.session.usuario.rol 
        }); 
    } else { 
        res.json({ logueado: false }); 
    }
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/');
});

app.listen(PORT, () => {
    console.log(`🚀 Sistema Seguro con Control de Roles en http://localhost:${PORT}`);
});