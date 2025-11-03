import { hash } from "bcryptjs";
import { NextRequest, NextResponse } from "next/server";
import { Pool } from "pg";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

export async function POST(req: NextRequest) {
  try {
    const { name, email, password, username } = await req.json();

    // Validation
    if (!email || !password || !name) {
      return NextResponse.json(
        { error: "Missing required fields" },
        { status: 400 }
      );
    }

    if (password.length < 8) {
      return NextResponse.json(
        { error: "Password must be at least 8 characters" },
        { status: 400 }
      );
    }

    // Check if user exists
    const existingUser = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email]
    );

    if (existingUser.rows.length > 0) {
      return NextResponse.json(
        { error: "User already exists" },
        { status: 400 }
      );
    }

    // Hash password
    const hashedPassword = await hash(password, 12);

    await pool.query("BEGIN");

    try {
      // Create user
      const result = await pool.query(
        "INSERT INTO users (name, email, username) VALUES($1, $2, $3) RETURNING id",
        [name, email, username || null]
      );

      const userId = result.rows[0].id;

      await pool.query(
        `INSERT INTO accounts ("userId", type, provider, "providerAccountId", password) 
         VALUES ($1, $2, $3, $4, $5)`,
        [userId, "credentials", "credentials", email, hashedPassword]
      );

      await pool.query("COMMIT");

      return NextResponse.json(
        { message: "User created successfully" },
        { status: 201 }
      );
    } catch (error) {
      // Rollback on error
      await pool.query("ROLLBACK");
      throw error;
    }
  } catch (error) {
    console.error("Registration error:", error);
    return NextResponse.json(
      { error: "Something went wrong" },
      { status: 500 }
    );
  }
}
