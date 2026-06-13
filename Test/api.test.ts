import request from "supertest";
import app, { db } from "../server";

describe("Movie API Integration Tests", () => {


  it("GET /api/movies should return 200 and an array", async () => {
    const res = await request(app).get("/api/movies");

    expect(res.statusCode).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
  });


  it("POST /api/movies should return 401 without token", async () => {
    const res = await request(app)
      .post("/api/movies")
      .send({
        title: "Test Movie",
        genre: "Action",
        year: 2025
      });

    expect(res.statusCode).toBe(401);
  });

  it("POST /api/login should return 400 if fields missing", async () => {
    const res = await request(app)
      .post("/api/login")
      .send({});

    expect(res.statusCode).toBe(400);
  });

  it("POST /api/login should return 401 for invalid credentials", async () => {
    const res = await request(app)
      .post("/api/login")
      .send({
        email: "wrong@email.com",
        password: "wrongpassword"
      });

    expect(res.statusCode).toBe(401);
  });

});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    db.end((err) => {
      if (err) reject(err);
      else resolve();
    });
  });
});