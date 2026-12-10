// CodeAlpha C++ Internship - Task 2: Login and Registration System
// Build: g++ -std=c++17 -O2 task2_login_system.cpp -o login
//
// Credentials are stored in "users.db", one line per user:  username:salt:hash
// The password is never stored. We store SHA-256(salt + password) with a random salt per user.
// NOTE: for real production systems use a slow KDF (bcrypt / scrypt / Argon2), not plain SHA-256.
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif
using namespace std;

const string DB_FILE = "users.db";

// ---------------- SHA-256 ----------------
namespace sha {
const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

string hash(const string& msg) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    vector<uint8_t> data(msg.begin(), msg.end());
    uint64_t bitLen = static_cast<uint64_t>(msg.size()) * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56) data.push_back(0);
    for (int i = 7; i >= 0; i--) data.push_back(static_cast<uint8_t>(bitLen >> (i * 8)));

    for (size_t off = 0; off < data.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t(data[off + 4 * i]) << 24) | (uint32_t(data[off + 4 * i + 1]) << 16) |
                   (uint32_t(data[off + 4 * i + 2]) << 8) | uint32_t(data[off + 4 * i + 3]);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    ostringstream out;
    for (uint32_t v : h) out << hex << setw(8) << setfill('0') << v;
    return out.str();
}
}  // namespace sha

// ---------------- helpers ----------------
string randomSalt(size_t bytes = 16) {
    random_device rd;
    ostringstream out;
    for (size_t i = 0; i < bytes; i++) out << hex << setw(2) << setfill('0') << (rd() & 0xFF);
    return out.str();
}

string readPassword(const string& prompt) {
    cout << prompt << flush;
    string pw;
#ifdef _WIN32
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n') {
        if (ch == '\b') { if (!pw.empty()) pw.pop_back(); }
        else pw += static_cast<char>(ch);
    }
    cout << "\n";
#else
    termios oldt{};
    bool tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &oldt) == 0;
    if (tty) {
        termios newt = oldt;
        newt.c_lflag &= ~ECHO;  // hide typing
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    getline(cin, pw);
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        cout << "\n";
    }
#endif
    return pw;
}

string readLine(const string& prompt) {
    cout << prompt << flush;
    string s;
    getline(cin, s);
    return s;
}

bool validUsername(const string& u, string& err) {
    if (u.size() < 3 || u.size() > 20) { err = "Username must be 3-20 characters."; return false; }
    for (unsigned char c : u)
        if (!isalnum(c) && c != '_') { err = "Username may only contain letters, digits and '_'."; return false; }
    return true;
}

bool validPassword(const string& p, string& err) {
    bool up = false, lo = false, di = false;
    for (unsigned char c : p) { up |= isupper(c); lo |= islower(c); di |= isdigit(c); }
    if (p.size() < 8 || !up || !lo || !di) {
        err = "Password needs 8+ characters with an uppercase letter, a lowercase letter and a digit.";
        return false;
    }
    return true;
}

struct Record { string salt, hash; };

// Look up a user in the file. Returns true and fills rec if found. Usernames are case-insensitive.
bool findUser(const string& username, Record& rec) {
    ifstream in(DB_FILE);
    string line;
    auto lower = [](string s) { for (auto& c : s) c = tolower((unsigned char)c); return s; };
    while (getline(in, line)) {
        size_t p1 = line.find(':'), p2 = line.find(':', p1 + 1);
        if (p1 == string::npos || p2 == string::npos) continue;
        if (lower(line.substr(0, p1)) == lower(username)) {
            rec.salt = line.substr(p1 + 1, p2 - p1 - 1);
            rec.hash = line.substr(p2 + 1);
            return true;
        }
    }
    return false;
}

// Constant-time-ish comparison to avoid leaking where strings differ.
bool safeEquals(const string& a, const string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

// ---------------- features ----------------
void registerUser() {
    cout << "\n--- Register ---\n";
    string username = readLine("Choose a username: "), err;
    if (!validUsername(username, err)) { cout << "[Error] " << err << "\n"; return; }
    Record tmp;
    if (findUser(username, tmp)) { cout << "[Error] That username is already taken.\n"; return; }

    string pw = readPassword("Choose a password: ");
    if (!validPassword(pw, err)) { cout << "[Error] " << err << "\n"; return; }
    if (pw != readPassword("Confirm password: ")) { cout << "[Error] Passwords do not match.\n"; return; }

    string salt = randomSalt();
    ofstream out(DB_FILE, ios::app);
    if (!out) { cout << "[Error] Could not write to " << DB_FILE << ".\n"; return; }
    out << username << ":" << salt << ":" << sha::hash(salt + pw) << "\n";
    cout << "[Success] Account '" << username << "' registered.\n";
}

void loginUser() {
    cout << "\n--- Login ---\n";
    string username = readLine("Username: ");
    string pw = readPassword("Password: ");
    Record rec;
    // Same message for "no such user" and "wrong password" so attackers can't enumerate users.
    if (findUser(username, rec) && safeEquals(sha::hash(rec.salt + pw), rec.hash))
        cout << "[Success] Welcome back, " << username << "!\n";
    else
        cout << "[Error] Invalid username or password.\n";
}

int main(int argc, char** argv) {
    if (argc > 1 && string(argv[1]) == "--selftest") {  // verifies SHA-256 against a known vector
        bool ok = sha::hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        cout << (ok ? "SHA-256 self-test passed\n" : "SHA-256 self-test FAILED\n");
        return ok ? 0 : 1;
    }
    while (true) {
        cout << "\n===== Login System =====\n1. Register\n2. Login\n3. Exit\n";
        string choice = readLine("Choose: ");
        if (!cin) break;
        if (choice == "1") registerUser();
        else if (choice == "2") loginUser();
        else if (choice == "3") { cout << "Goodbye!\n"; break; }
        else cout << "Invalid choice.\n";
    }
    return 0;
}
