const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const bodyParser = require('body-parser');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// 中间件
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// 静态文件服务
app.use(express.static(path.join(__dirname)));

// JWT密钥
const JWT_SECRET = process.env.JWT_SECRET || 'accounting_system_secret_key';

// SQLite数据库连接
const db = new sqlite3.Database('./accounting.db', (err) => {
  if (err) {
    console.error('数据库连接失败:', err);
    return;
  }
  console.log('SQLite数据库连接成功');
  
  // 初始化数据库表
  initDatabase();
});

// 初始化数据库表
function initDatabase() {
  // 创建用户表
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    password_hash TEXT NOT NULL,
    avatar_url TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  // 创建交易记录表
  db.run(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('income', 'expense')),
    category TEXT NOT NULL,
    amount REAL NOT NULL,
    date DATETIME NOT NULL,
    remark TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);

  // 创建预算表
  db.run(`CREATE TABLE IF NOT EXISTS budgets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    amount REAL NOT NULL,
    spent REAL DEFAULT 0.00,
    period TEXT NOT NULL CHECK (period IN ('monthly', 'yearly')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(user_id, category, period)
  )`);

  // 创建分类表
  db.run(`CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL CHECK (type IN ('income', 'expense')),
    icon TEXT NOT NULL,
    color TEXT NOT NULL,
    is_default INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`, () => {
    // 插入默认分类数据
    const categories = [
      // 支出分类
      ['餐饮', 'expense', 'cutlery', 'danger', 1],
      ['购物', 'expense', 'shopping-bag', 'primary', 1],
      ['交通', 'expense', 'car', 'secondary', 1],
      ['娱乐', 'expense', 'film', 'info', 1],
      ['医疗', 'expense', 'medkit', 'danger', 1],
      ['教育', 'expense', 'graduation-cap', 'warning', 1],
      ['住房', 'expense', 'home', 'secondary', 1],
      ['其他', 'expense', 'ellipsis-h', 'text-secondary', 1],
      // 收入分类
      ['工资', 'income', 'money', 'secondary', 1],
      ['奖金', 'income', 'gift', 'secondary', 1],
      ['投资', 'income', 'line-chart', 'secondary', 1],
      ['兼职', 'income', 'briefcase', 'secondary', 1],
      ['其他收入', 'income', 'ellipsis-h', 'secondary', 1]
    ];

    const stmt = db.prepare("INSERT OR IGNORE INTO categories (name, type, icon, color, is_default) VALUES (?, ?, ?, ?, ?)");
    categories.forEach(category => {
      stmt.run(category);
    });
    stmt.finalize();
    
    // 创建测试用户
    createTestUser();
  });
}

// 创建测试用户
function createTestUser() {
  const hashedPassword = bcrypt.hashSync('123456', 10);
  db.get('SELECT id FROM users WHERE username = ?', ['testuser'], (err, row) => {
    if (!row) {
      db.run('INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)', 
        ['testuser', 'test@example.com', hashedPassword], 
        (err) => {
          if (err) {
            console.error('创建测试用户失败:', err);
          } else {
            console.log('测试用户创建成功');
          }
        });
    } else {
      console.log('测试用户已存在');
    }
  });
}

// JWT认证中间件
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: '访问令牌缺失' });
  }
  
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: '令牌无效' });
    }
    req.user = user;
    next();
  });
}

// 用户注册
app.post('/api/register', (req, res) => {
  const { username, email, phone, password } = req.body;
  
  // 验证输入
  if (!username || !email || !password) {
    return res.status(400).json({ error: '用户名、邮箱和密码不能为空' });
  }
  
  // 验证手机号（如果提供）
  if (phone && !/^1[3-9]\d{9}$/.test(phone)) {
    return res.status(400).json({ error: '请输入11位手机号' });
  }
  
  // 检查用户是否已存在
  db.get('SELECT id FROM users WHERE username = ? OR email = ?', [username, email], (err, row) => {
    if (err) {
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    if (row) {
      return res.status(400).json({ error: '用户名或邮箱已存在' });
    }
    
    // 加密密码
    const hashedPassword = bcrypt.hashSync(password, 10);
    
    // 创建用户
    db.run('INSERT INTO users (username, email, phone, password_hash) VALUES (?, ?, ?, ?)', 
      [username, email, phone, hashedPassword], 
      function(err) {
        if (err) {
          return res.status(500).json({ error: '注册失败' });
        }
        
        res.status(201).json({
          message: '注册成功',
          userId: this.lastID
        });
      });
  });
});

// 用户登录
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  
  // 验证输入
  if (!username || !password) {
    return res.status(400).json({ error: '用户名和密码不能为空' });
  }
  
  // 查找用户
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err) {
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    if (!user) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }
    
    // 验证密码
    const passwordValid = bcrypt.compareSync(password, user.password_hash);
    if (!passwordValid) {
      return res.status(401).json({ error: '用户名或密码错误' });
    }
    
    // 生成JWT令牌
    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: '24h' }
    );
    
    res.json({
      message: '登录成功',
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email
      }
    });
  });
});

// 获取用户信息
app.get('/api/user', authenticateToken, (req, res) => {
  db.get('SELECT id, username, email, phone, avatar_url FROM users WHERE id = ?', [req.user.id], (err, user) => {
    if (err) {
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    if (!user) {
      return res.status(404).json({ error: '用户不存在' });
    }
    
    res.json(user);
  });
});

// 获取分类
app.get('/api/categories', (req, res) => {
  const { type } = req.query;
  let query = 'SELECT * FROM categories';
  let params = [];
  
  if (type) {
    query += ' WHERE type = ?';
    params.push(type);
  }
  
  db.all(query, params, (err, categories) => {
    if (err) {
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    res.json(categories);
  });
});

// 获取交易记录
app.get('/api/transactions', authenticateToken, (req, res) => {
  console.log('收到获取交易记录请求，用户ID:', req.user.id);
  const { type, category, startDate, endDate, limit = 50, offset = 0 } = req.query;
  
  let query = 'SELECT * FROM transactions WHERE user_id = ?';
  let params = [req.user.id];
  
  if (type) {
    query += ' AND type = ?';
    params.push(type);
  }
  
  if (category) {
    query += ' AND category = ?';
    params.push(category);
  }
  
  if (startDate) {
    query += ' AND date >= ?';
    params.push(startDate);
  }
  
  if (endDate) {
    query += ' AND date <= ?';
    params.push(endDate);
  }
  
  query += ' ORDER BY date DESC LIMIT ? OFFSET ?';
  params.push(parseInt(limit), parseInt(offset));
  
  db.all(query, params, (err, transactions) => {
    if (err) {
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    res.json(transactions);
  });
});

// 添加交易记录
app.post('/api/transactions', authenticateToken, (req, res) => {
  console.log('收到添加交易记录请求:', req.body);
  const { type, category, amount, date, remark } = req.body;
  
  // 验证输入
  if (!type || !category || !amount || !date) {
    return res.status(400).json({ error: '类型、分类、金额和日期不能为空' });
  }
  
  if (!['income', 'expense'].includes(type)) {
    return res.status(400).json({ error: '类型必须是income或expense' });
  }
  
  // 添加交易记录
  db.run('INSERT INTO transactions (user_id, type, category, amount, date, remark) VALUES (?, ?, ?, ?, ?, ?)', 
    [req.user.id, type, category, amount, date, remark], 
    function(err) {
      if (err) {
        console.error('插入记录错误:', err);
        return res.status(500).json({ error: '添加交易记录失败' });
      }
      
      res.status(201).json({
        message: '交易记录添加成功',
        transactionId: this.lastID
      });
    });
});

// 获取预算
app.get('/api/budgets', authenticateToken, (req, res) => {
  const { period } = req.query;
  
  let query = 'SELECT * FROM budgets WHERE user_id = ?';
  let params = [req.user.id];
  
  if (period) {
    query += ' AND period = ?';
    params.push(period);
  }
  
  db.all(query, params, (err, budgets) => {
    if (err) {
      console.error('数据库查询错误:', err);
      return res.status(500).json({ error: '数据库查询失败' });
    }
    
    res.json(budgets);
  });
});

// 添加或更新预算
app.post('/api/budgets', authenticateToken, (req, res) => {
  const { category, amount, period } = req.body;
  
  // 验证输入
  if (!category || !amount || !period) {
    return res.status(400).json({ error: '分类、金额和周期不能为空' });
  }
  
  if (!['monthly', 'yearly'].includes(period)) {
    return res.status(400).json({ error: '周期必须是monthly或yearly' });
  }
  
  // 检查预算是否已存在
  db.get('SELECT id FROM budgets WHERE user_id = ? AND category = ? AND period = ?', 
    [req.user.id, category, period], 
    (err, budget) => {
      if (err) {
        console.error('查询预算失败:', err);
        return res.status(500).json({ error: '预算设置失败' });
      }
      
      if (budget) {
        // 更新现有预算
        db.run('UPDATE budgets SET amount = ? WHERE id = ?', [amount, budget.id], (err) => {
          if (err) {
            console.error('更新预算失败:', err);
            return res.status(500).json({ error: '预算更新失败' });
          }
          
          res.json({
            message: '预算更新成功',
            budgetId: budget.id
          });
        });
      } else {
        // 添加新预算
        db.run('INSERT INTO budgets (user_id, category, amount, period) VALUES (?, ?, ?, ?)', 
          [req.user.id, category, amount, period], 
          function(err) {
            if (err) {
              console.error('添加预算失败:', err);
              return res.status(500).json({ error: '预算设置失败' });
            }
            
            res.status(201).json({
              message: '预算设置成功',
              budgetId: this.lastID
            });
          });
      }
    });
});

// 根路径路由
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'accounting-prototype.html'));
});

// 启动服务器
app.listen(PORT, () => {
  console.log(`智慧记账系统服务器运行在 http://localhost:${PORT}`);
  console.log(`数据库查看器: http://localhost:${PORT}/database-viewer`);
  console.log(`API端点: http://localhost:${PORT}/api`);
});