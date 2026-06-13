import express, { Request, Response, NextFunction } from "express";
import cors from "cors";
import mysql from "mysql2";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import multer from "multer";
import path from "path";
import fs from "fs";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());
app.use("/uploads", express.static("uploads"));
const PORT = 5000;
const JWT_SECRET = "supersecretkey123";


declare global {
  namespace Express {
    interface Request {
      user?: any;
    }
  }
}


export const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "",
  database: "movie"
});

if (process.env.NODE_ENV !== "test") {
  db.connect((err) => {
    if (err) console.error("Database connection failed:", err);
    else console.log("Connected to MySQL ✅");
  });
}


if (!fs.existsSync("uploads")) {
  fs.mkdirSync("uploads");
}


const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, "uploads/"),
  filename: (_, file, cb) =>
    cb(null, Date.now() + path.extname(file.originalname))
});
const upload = multer({ storage });
app.use("/uploads", express.static("uploads"));


const authenticateToken = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader?.split(" ")[1];

  if (!token) return res.sendStatus(401);

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

const authorizeAdmin = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  if (req.user?.role !== "admin") {
    return res.status(403).json({ message: "Admin access only" });
  }
  next();
};


app.post("/api/register", async (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password)
    return res.status(400).json({ message: "Missing fields" });

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
    [username, email, hashedPassword, "user"],
    (err) => {
      if (err) return res.status(400).json({ message: "User exists" });
      res.status(201).json({ message: "User registered ✅" });
    }
  );
});


app.post("/api/login", (req, res) => {
  const { email, password } = req.body;

  if (!email || !password)
    return res.status(400).json({ message: "Missing fields" });

  db.query(
    "SELECT * FROM users WHERE email = ?",
    [email],
    async (err, results: any) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (!results.length)
        return res.status(401).json({ message: "User not found" });

      const user = results[0];
      const isMatch = await bcrypt.compare(password, user.password_hash);

      if (!isMatch)
        return res.status(401).json({ message: "Invalid password" });

      const token = jwt.sign(
        { id: user.id, role: user.role },
        JWT_SECRET,
        { expiresIn: "2h" }
      );

      res.json({ token, role: user.role });
    }
  );
});



app.get("/api/movies", (req, res) => {
  const {
    title,
    genre,
    year,
    minRating,
    sortBy,
    order,
    page = 1,
    limit = 10
  } = req.query;

  let sql = "SELECT * FROM movies WHERE 1=1";
  const params: any[] = [];


if (title) {
  sql += " AND title = ?";
  params.push(title);
}

  if (genre) {
    sql += " AND genre = ?";
    params.push(genre);
  }


  if (year) {
    sql += " AND year = ?";
    params.push(year);
  }


  if (minRating) {
    sql += " AND rating >= ?";
    params.push(minRating);
  }


  if (sortBy) {
    const validColumns = ["title", "year", "rating"];
    if (validColumns.includes(sortBy as string)) {
      sql += ` ORDER BY ${sortBy}`;
      if (order === "desc") {
        sql += " DESC";
      } else {
        sql += " ASC";
      }
    }
  }


  const pageNumber = parseInt(page as string);
  const limitNumber = parseInt(limit as string);
  const offset = (pageNumber - 1) * limitNumber;

  sql += " LIMIT ? OFFSET ?";
  params.push(limitNumber, offset);

  db.query(sql, params, (err, results) => {
    if (err)
      return res.status(500).json({ message: "Database error" });

    res.json(results);
  });
});




app.post(
  "/api/movies",
  authenticateToken,
  authorizeAdmin,
  (req, res) => {
    const { title, genre, year, rating } = req.body;

    if (!title || !genre || !year) {
      return res.status(400).json({ message: "Missing fields" });
    }

    db.query(
      "INSERT INTO movies (title, genre, year, rating) VALUES (?, ?, ?, ?)",
      [title, genre, year, rating || 0],
      (err) => {
        if (err)
          return res.status(500).json({ message: "Insert failed" });

        res.status(201).json({ message: "Movie added ✅" });
      }
    );
  }
);




app.delete(
  "/api/movies/:id",
  authenticateToken,
  authorizeAdmin,
  (req, res) => {
    const movieId = req.params.id;

    db.query(
      "DELETE FROM favorites WHERE movie_id = ?",
      [movieId],
      () => {
        db.query(
          "DELETE FROM movies WHERE id = ?",
          [movieId],
          (err) => {
            if (err)
              return res
                .status(500)
                .json({ message: "Delete failed" });

            res.json({ message: "Movie deleted ✅" });
          }
        );
      }
    );
  }
);

app.get("/api/favorites", authenticateToken, (req, res) => {
  db.query(
    `
    SELECT favorites.id, movies.id AS movie_id,
           movies.title, movies.genre, movies.year
    FROM favorites
    JOIN movies ON favorites.movie_id = movies.id
    WHERE favorites.user_id = ?
    `,
    [req.user.id],
    (err, results) => {
      if (err)
        return res.status(500).json({ message: "Database error" });
      res.json(results);
    }
  );
});

app.post("/api/favorites/:movieId", authenticateToken, (req, res) => {
  db.query(
    "INSERT INTO favorites (user_id, movie_id) VALUES (?, ?)",
    [req.user.id, req.params.movieId],
    (err) => {
      if (err)
        return res.status(500).json({ message: "Already added" });
      res.json({ message: "Added to favorites ✅" });
    }
  );
});

app.delete("/api/favorites/:id", authenticateToken, (req, res) => {
  db.query(
    "DELETE FROM favorites WHERE id = ? AND user_id = ?",
    [req.params.id, req.user.id],
    (err) => {
      if (err)
        return res.status(500).json({ message: "Delete failed" });
      res.json({ message: "Deleted ✅" });
    }
  );
});


app.post("/api/messages", authenticateToken, (req, res) => {
  const { message } = req.body;

  if (!message || message.trim() === "") {
    return res.status(400).json({ message: "Message cannot be empty" });
  }

  db.query(
    "INSERT INTO messages (user_id, message) VALUES (?, ?)",
    [req.user.id, message],
    (err) => {
      if (err) {
        console.error("Insert message error:", err);
        return res.status(500).json({ message: "Send failed" });
      }

      res.json({ message: "Message sent ✅" });
    }
  );
});


app.get("/api/messages/my", authenticateToken, (req, res) => {
  db.query(
    `
    SELECT id, message, reply, created_at
    FROM messages
    WHERE user_id = ?
    ORDER BY id DESC
    `,
    [req.user.id],
    (err, results) => {
      if (err)
        return res.status(500).json({ message: "Database error" });

      res.json(results);
    }
  );
});



app.get(
  "/api/messages",
  authenticateToken,
  authorizeAdmin,
  (req, res) => {
    db.query(
      `
      SELECT messages.*, users.email
      FROM messages
      JOIN users ON messages.user_id = users.id
      ORDER BY messages.id DESC
      `,
      (err, results) => {
        if (err)
          return res.status(500).json({ message: "Database error" });

        res.json(results);
      }
    );
  }
);



app.put(
  "/api/messages/:id/reply",
  authenticateToken,
  authorizeAdmin,
  (req, res) => {
    const { reply } = req.body;

    if (!reply || reply.trim() === "") {
      return res.status(400).json({ message: "Reply cannot be empty" });
    }

    db.query(
      "UPDATE messages SET reply = ? WHERE id = ?",
      [reply, req.params.id],
      (err) => {
        if (err)
          return res.status(500).json({ message: "Reply failed" });

        res.json({ message: "Reply sent ✅" });
      }
    );
  }
);



app.delete(
  "/api/messages/:id",
  authenticateToken,
  authorizeAdmin,
  (req, res) => {
    db.query(
      "DELETE FROM messages WHERE id = ?",
      [req.params.id],
      (err) => {
        if (err)
          return res.status(500).json({ message: "Delete failed" });

        res.json({ message: "Message deleted ✅" });
      }
    );
  }
);

app.get("/api/me", authenticateToken, (req, res) => {
  db.query(
    "SELECT id, username, email, profile_photo, role FROM users WHERE id = ?",
    [req.user.id],
    (err, results: any) => {
      if (!results.length)
        return res.status(404).json({ message: "User not found" });

      res.json(results[0]);
    }
  );
});


app.post(
  "/api/upload-avatar",
  authenticateToken,
  upload.single("profile_photo"),
  (req: Request, res: Response) => {
    if (!req.file) {
      return res.status(400).json({ message: "No file uploaded" });
    }

    const imagePath = `/uploads/${req.file.filename}`;

    db.query(
      "UPDATE users SET profile_photo = ? WHERE id = ?",
      [imagePath, req.user.id],
      (err) => {
        if (err) {
          console.error("Update avatar error:", err);
          return res.status(500).json({ message: "Update failed" });
        }

        res.json({
          message: "Avatar updated ✅",
          profile_photo: imagePath
        });
      }
    );
  }
);

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

export default app;