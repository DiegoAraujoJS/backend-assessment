import bcrypt from "bcrypt";
import { pool } from "../db";
describe("User registration tests", () => {
  it('Should validate against missing fields', async () => {
    const response = await fetch('http://localhost:4000/auth/register', {
      method: "POST",
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        password: "123456"
      })
    })

    expect(response.status).toBe(400)
  });

  it('Should validate the email', async () => {
    const response = await fetch('http://localhost:4000/auth/register', {
      method: "POST",
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: "invalidemail",
        password: "123456"
      })
    })

    expect(response.status).toBe(400)
  });

  it('Should create a user', async () => {
    const body = {
        // We'll use the codestring testuserAVJSDJKFS to later remove these test users via script.
        email: `johndoe${Math.random()}+testuserAVJSDJKFS@gmail.com`,
        password: "123456"
      }
    const response = await fetch('http://localhost:4000/auth/register', {
      method: "POST",
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body)
    })

    expect(response.status).toBe(200)
  });


});


describe("User login tests", () => {

  it('Should login with a user and be able to read its data', async () => {
    
    const email = "johndoe@gmail.com"
    const password = "123456"
    const hashed = await bcrypt.hash(password, 10);

    // Create a user we will login to 
    await pool.query(
      "INSERT INTO users (email, password) VALUES ($1, $2)",
      [email, hashed]
    ).catch(() => {})

    const body = {
        email,
        password
      }

    const response = await fetch('http://localhost:4000/auth/login', {
      method: "POST",
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body)
    })

    expect(response.status).toBe(200)
    const response_body = await response.json()
    expect('token' in response_body && response_body.token).toBeTruthy()


    const get_profile_response = await fetch('http://localhost:4000/profile', {
      method: "GET",
      headers: {
        'Content-Type': 'application/json',
        'authorization-token': response_body.token
      },
    })

    expect(get_profile_response.status).toBe(200)
    const get_profile_response_body = await get_profile_response.json()
    expect('email' in get_profile_response_body && get_profile_response_body.email === "johndoe@gmail.com")
  });
})


