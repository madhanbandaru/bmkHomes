package com.bmk.smarthome.controller;

import com.bmk.smarthome.model.Home;
import com.bmk.smarthome.model.HomeMember;
import com.bmk.smarthome.model.User;
import com.bmk.smarthome.repository.HomeMemberRepository;
import com.bmk.smarthome.repository.HomeRepository;
import com.bmk.smarthome.repository.UserRepository;
import com.bmk.smarthome.util.CryptoUtil;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.*;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class SmartHomeController {

    private final UserRepository userRepo;
    private final HomeRepository homeRepo;
    private final HomeMemberRepository memberRepo;
    private final CryptoUtil crypto;

    @Value("${app.google.web-client-id:}")
    private String googleWebClientId;

    public SmartHomeController(UserRepository userRepo, HomeRepository homeRepo,
                               HomeMemberRepository memberRepo, CryptoUtil crypto) {
        this.userRepo = userRepo;
        this.homeRepo = homeRepo;
        this.memberRepo = memberRepo;
        this.crypto = crypto;
    }

    // 1. Health Check (for Render & UptimeRobot)
    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "service", "BMK Smart Home Backend");
    }

    // 2. Register (Name & Email Encrypted + Password Hashed)
    @PostMapping("/auth/register")
    public ResponseEntity<?> register(@RequestBody Map<String, String> req) {
        String rawEmail = req.get("email");
        String rawPassword = req.get("password");
        if (rawEmail == null || rawEmail.isBlank() || rawPassword == null || rawPassword.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email and password are required"));
        }

        String normalizedEmail = rawEmail.trim().toLowerCase(Locale.ROOT);
        String emailHash = crypto.sha256(normalizedEmail);
        Optional<User> existingOpt = userRepo.findByEmailHash(emailHash);
        if (existingOpt.isPresent()) {
            User existing = existingOpt.get();
            if (existing.getPasswordHash() == null && existing.getGoogleId() != null) {
                return ResponseEntity.badRequest().body(Map.of(
                        "error", "This email is registered with Google. Sign in with Google or use Forgot Password."
                ));
            }
            return ResponseEntity.badRequest().body(Map.of("error", "Email already registered"));
        }

        User user = new User();
        user.setEncryptedName(crypto.encrypt(req.getOrDefault("name", "BMK User")));
        user.setEncryptedEmail(crypto.encrypt(normalizedEmail));
        user.setEmailHash(emailHash);
        user.setPasswordHash(crypto.hashPassword(rawPassword));
        user.setGender(req.getOrDefault("gender", "OTHER").toUpperCase());
        user.setAuthProvider("LOCAL");
        user.setSessionToken(UUID.randomUUID().toString());
        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);

        return ResponseEntity.ok(buildAuthResponse(user, null));
    }

    // 3. Login (Always allows ADMIN / MEMBER / GUEST even without home or nodes)
    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> req) {
        String email = req.get("email");
        String password = req.get("password");
        if (email == null || password == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email and password are required"));
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        String emailHash = crypto.sha256(normalizedEmail);
        Optional<User> opt = userRepo.findByEmailHash(emailHash);

        if (opt.isEmpty() || opt.get().getPasswordHash() == null
                || !crypto.verifyPassword(password, opt.get().getPasswordHash())) {
            return ResponseEntity.status(401).body(Map.of(
                    "error", "Invalid email or password (or sign in with Google)"
            ));
        }

        User user = opt.get();
        HomeMember activeMembership = pickBestMembership(user.getId());

        user.setSessionToken(UUID.randomUUID().toString());
        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);

        return ResponseEntity.ok(buildAuthResponse(user, activeMembership));
    }

    // 4. Google OAuth Login / Auto-Register (Linked by googleId + emailHash)
    @PostMapping("/auth/google")
    public ResponseEntity<?> googleAuth(@RequestBody Map<String, String> req) {
        String idToken = req.get("idToken");
        if (idToken == null || idToken.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Google ID Token is required"));
        }

        try {
            java.net.http.HttpClient httpClient = java.net.http.HttpClient.newHttpClient();
            String encodedToken = java.net.URLEncoder.encode(idToken, java.nio.charset.StandardCharsets.UTF_8);
            java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodedToken))
                    .GET()
                    .build();

            java.net.http.HttpResponse<String> response =
                    httpClient.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                return ResponseEntity.status(401).body(Map.of("error", "Invalid Google token"));
            }

            org.springframework.boot.json.JsonParser jsonParser =
                    org.springframework.boot.json.JsonParserFactory.getJsonParser();
            Map<String, Object> googleUser = jsonParser.parseMap(response.body());

            Object emailObj = googleUser.get("email");
            if (emailObj == null) {
                return ResponseEntity.status(401).body(Map.of("error", "Invalid Google token"));
            }

            Object emailVerifiedObj = googleUser.get("email_verified");
            if (emailVerifiedObj != null && !"true".equalsIgnoreCase(emailVerifiedObj.toString())) {
                return ResponseEntity.status(401).body(Map.of("error", "Google email is not verified"));
            }

            if (googleWebClientId != null && !googleWebClientId.isBlank()) {
                Object audObj = googleUser.get("aud");
                if (audObj == null || !googleWebClientId.trim().equals(audObj.toString().trim())) {
                    return ResponseEntity.status(401).body(Map.of("error", "Token audience mismatch"));
                }
            }

            String email = emailObj.toString().trim().toLowerCase(Locale.ROOT);
            String googleSub = googleUser.get("sub") != null ? googleUser.get("sub").toString() : null;
            String name = googleUser.getOrDefault("name", "BMK User").toString();
            String emailHash = crypto.sha256(email);

            Optional<User> opt = (googleSub != null)
                    ? userRepo.findByGoogleId(googleSub).or(() -> userRepo.findByEmailHash(emailHash))
                    : userRepo.findByEmailHash(emailHash);

            User user;
            if (opt.isPresent()) {
                user = opt.get();
                if (user.getGoogleId() == null && googleSub != null) {
                    user.setGoogleId(googleSub);
                }
                if ("LOCAL".equals(user.getAuthProvider())) {
                    user.setAuthProvider("LOCAL_AND_GOOGLE");
                }
            } else {
                user = new User();
                user.setEncryptedName(crypto.encrypt(name));
                user.setEncryptedEmail(crypto.encrypt(email));
                user.setEmailHash(emailHash);
                user.setGoogleId(googleSub);
                user.setPasswordHash(null);
                user.setAuthProvider("GOOGLE");
                user.setGender("OTHER");
                user = userRepo.save(user);
            }

            HomeMember activeMembership = pickBestMembership(user.getId());

            user.setSessionToken(UUID.randomUUID().toString());
            user.setLastActiveAt(LocalDateTime.now());
            userRepo.save(user);

            return ResponseEntity.ok(buildAuthResponse(user, activeMembership));
        } catch (Exception e) {
            return ResponseEntity.status(401).body(Map.of("error", "Google verification failed"));
        }
    }

    // 5. Check Access (Only blocks when sessionToken is cleared / force-logged-out)
    @GetMapping("/auth/check-access")
    public ResponseEntity<?> checkAccess(@RequestHeader("Authorization") String token) {
        Optional<User> opt = userRepo.findBySessionToken(token);
        if (opt.isEmpty()) {
            return ResponseEntity.status(401).body(Map.of("error", "Session expired or logged out by Admin"));
        }

        User user = opt.get();
        HomeMember activeMembership = pickBestMembership(user.getId());
        String status = activeMembership != null ? activeMembership.getStatus() : "NO_HOME";

        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);
        return ResponseEntity.ok(Map.of("status", status));
    }

    @PostMapping("/auth/forgot-password")
    public ResponseEntity<?> forgotPassword(@RequestBody Map<String, String> req) {
        String email = req.get("email");
        if (email == null || email.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email is required"));
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        String emailHash = crypto.sha256(normalizedEmail);
        Optional<User> opt = userRepo.findByEmailHash(emailHash);

        if (opt.isEmpty()) {
            return ResponseEntity.ok(Map.of("message", "If that email is registered, an OTP has been sent."));
        }

        User user = opt.get();
        String otp = String.format("%06d", new Random().nextInt(1_000_000));
        user.setResetOtpHash(crypto.sha256(otp));
        user.setResetOtpExpiresAt(LocalDateTime.now().plusMinutes(10));
        userRepo.save(user);

        System.out.println("BMK RESET OTP for " + normalizedEmail + ": " + otp);

        return ResponseEntity.ok(Map.of("message", "OTP sent to your email (valid for 10 mins)."));
    }

    @PostMapping("/auth/reset-password")
    public ResponseEntity<?> resetPassword(@RequestBody Map<String, String> req) {
        String email = req.get("email");
        String otp = req.get("otp");
        String newPassword = req.get("newPassword");

        if (email == null || otp == null || newPassword == null || newPassword.length() < 6) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email, OTP, and password (min 6 chars) are required"));
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        Optional<User> opt = userRepo.findByEmailHash(crypto.sha256(normalizedEmail));
        if (opt.isEmpty()) {
            return ResponseEntity.status(400).body(Map.of("error", "Invalid OTP or email"));
        }

        User user = opt.get();
        if (user.getResetOtpHash() == null || user.getResetOtpExpiresAt() == null
                || LocalDateTime.now().isAfter(user.getResetOtpExpiresAt())) {
            return ResponseEntity.status(400).body(Map.of("error", "OTP expired. Request a new one."));
        }

        if (!user.getResetOtpHash().equals(crypto.sha256(otp.trim()))) {
            return ResponseEntity.status(400).body(Map.of("error", "Invalid OTP"));
        }

        user.setPasswordHash(crypto.hashPassword(newPassword));
        if ("GOOGLE".equals(user.getAuthProvider())) {
            user.setAuthProvider("LOCAL_AND_GOOGLE");
        }
        user.setResetOtpHash(null);
        user.setResetOtpExpiresAt(null);
        user.setSessionToken(null);
        userRepo.save(user);

        return ResponseEntity.ok(Map.of("message", "Password updated. Please login with your new password."));
    }

    // 6. Create Home (User becomes ADMIN)
    @PostMapping("/homes/create")
    public ResponseEntity<?> createHome(@RequestHeader("Authorization") String token,
                                        @RequestBody Map<String, String> req) {
        User user = userRepo.findBySessionToken(token).orElseThrow();
        String code = "BMK-" + (1000 + new Random().nextInt(9000));

        Home home = new Home();
        home.setHomeName(req.getOrDefault("homeName", "BMK HOMES AUTO"));
        home.setJoinCode(code);
        home.setAdminId(user.getId());
        home.setLayoutJson(req.getOrDefault("layoutJson", "[]"));
        homeRepo.save(home);

        HomeMember admin = new HomeMember();
        admin.setHomeId(home.getId());
        admin.setUserId(user.getId());
        admin.setRole("ADMIN");
        admin.setStatus("APPROVED");
        memberRepo.save(admin);

        return ResponseEntity.ok(Map.of(
                "homeId", home.getId(),
                "homeName", home.getHomeName(),
                "joinCode", code,
                "role", "ADMIN"
        ));
    }

    // 7. Join Home (Keeps sessionToken active so user can still access app/other homes)
    @PostMapping("/homes/join")
    public ResponseEntity<?> joinHome(@RequestHeader("Authorization") String token,
                                      @RequestBody Map<String, Object> req) {
        User user = userRepo.findBySessionToken(token).orElseThrow();
        String rawCode = Objects.toString(req.get("joinCode"), "").trim().toUpperCase(Locale.ROOT);
        Optional<Home> homeOpt = homeRepo.findByJoinCode(rawCode);
        if (homeOpt.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid Home Code"));
        }

        Home home = homeOpt.get();
        String requestedRole = Objects.toString(req.get("requestedRole"), "MEMBER").toUpperCase(Locale.ROOT);
        if (!"GUEST".equals(requestedRole)) requestedRole = "MEMBER";

        HomeMember member = memberRepo.findByHomeIdAndUserId(home.getId(), user.getId())
                .orElseGet(() -> {
                    HomeMember m = new HomeMember();
                    m.setHomeId(home.getId());
                    m.setUserId(user.getId());
                    return m;
                });

        if (!"ADMIN".equalsIgnoreCase(member.getRole())) {
            member.setRole(requestedRole);
            member.setStatus("PENDING");
            memberRepo.save(member);
        }

        return ResponseEntity.ok(Map.of(
                "homeId", home.getId(),
                "homeName", home.getHomeName(),
                "joinCode", home.getJoinCode(),
                "role", member.getRole(),
                "status", member.getStatus(),
                "message", "Request sent to Admin. Wait for approval."
        ));
    }

    // 8. Admin: View All Active & Pending Members (ADMIN pinned first)
    @GetMapping("/homes/{homeId}/members")
    public ResponseEntity<?> getMembers(@RequestHeader("Authorization") String token, @PathVariable Long homeId) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Admin only"));
        }

        List> result = new ArrayList<>();
        for (HomeMember m : memberRepo.findByHomeId(homeId)) {
            userRepo.findById(m.getUserId()).ifPresent(u -> {
                Map<String, Object> map = new HashMap<>();
                map.put("userId", u.getId());
                map.put("name", crypto.decrypt(u.getEncryptedName()));
                map.put("email", crypto.decrypt(u.getEncryptedEmail()));
                map.put("gender", u.getGender());
                map.put("role", m.getRole());
                map.put("status", m.getStatus());
                map.put("lastActiveAt", u.getLastActiveAt());
                map.put("isLoggedIn", u.getSessionToken() != null);
                result.add(map);
            });
        }
        result.sort((a, b) -> {
            int aAdm = "ADMIN".equals(a.get("role")) ? 0 : 1;
            int bAdm = "ADMIN".equals(b.get("role")) ? 0 : 1;
            return Integer.compare(aAdm, bAdm);
        });
        return ResponseEntity.ok(result);
    }

    // 9. Admin: Approve / Guest / Force Logout / Revoke Member
    @PutMapping("/homes/{homeId}/members/{targetUserId}")
    public ResponseEntity<?> manageMember(@RequestHeader("Authorization") String token,
                                          @PathVariable Long homeId,
                                          @PathVariable Long targetUserId,
                                          @RequestBody Map<String, Object> req) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Admin only"));
        }
        if (targetUserId.equals(admin.getId())) {
            return ResponseEntity.badRequest().body(Map.of("error", "Admin cannot modify their own access"));
        }

        String action = Objects.toString(req.get("action"), "").toUpperCase(Locale.ROOT);
        HomeMember member = memberRepo.findByHomeIdAndUserId(homeId, targetUserId).orElseThrow();
        if ("ADMIN".equalsIgnoreCase(member.getRole())) {
            return ResponseEntity.badRequest().body(Map.of("error", "Cannot modify ADMIN member"));
        }

        User targetUser = userRepo.findById(targetUserId).orElseThrow();

        if ("APPROVE".equals(action)) {
            if (!"APPROVED".equals(member.getStatus())) {
                long count = memberRepo.countByHomeIdAndStatus(homeId, "APPROVED");
                if (count >= 10) {
                    return ResponseEntity.badRequest().body(Map.of("error", "Max 10 members limit reached"));
                }
            }
            member.setStatus("APPROVED");
            if (req.get("role") != null) {
                String r = req.get("role").toString().toUpperCase(Locale.ROOT);
                if ("MEMBER".equals(r) || "GUEST".equals(r)) {
                    member.setRole(r);
                }
            }
            if (req.get("guestExpiresAt") != null) {
                try {
                    Instant.parse(req.get("guestExpiresAt").toString());
                } catch (Exception ignored) {}
            }
            memberRepo.save(member);
        } else if ("FORCE_LOGOUT".equals(action)) {
            targetUser.setSessionToken(null);
            userRepo.save(targetUser);
        } else if ("REVOKE".equals(action)) {
            member.setStatus("REVOKED");
            memberRepo.save(member);
            targetUser.setSessionToken(null);
            userRepo.save(targetUser);
        }

        return ResponseEntity.ok(Map.of(
                "message", "Action " + action + " completed",
                "status", member.getStatus(),
                "role", member.getRole()
        ));
    }

    // 9b. Admin: Permanently Delete / Remove a Member's Access (Protects Admin Row)
    @DeleteMapping("/homes/{homeId}/members/{targetUserId}")
    public ResponseEntity<?> deleteMember(@RequestHeader("Authorization") String token,
                                          @PathVariable Long homeId,
                                          @PathVariable Long targetUserId) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Admin only"));
        }
        if (targetUserId.equals(admin.getId())) {
            return ResponseEntity.badRequest().body(Map.of("error", "Admin cannot delete their own access"));
        }

        HomeMember member = memberRepo.findByHomeIdAndUserId(homeId, targetUserId).orElse(null);
        if (member == null) {
            return ResponseEntity.status(404).body(Map.of("error", "Member not found"));
        }
        if ("ADMIN".equalsIgnoreCase(member.getRole())) {
            return ResponseEntity.badRequest().body(Map.of("error", "Cannot remove ADMIN member"));
        }

        memberRepo.delete(member);
        userRepo.findById(targetUserId).ifPresent(targetUser -> {
            targetUser.setSessionToken(null);
            userRepo.save(targetUser);
        });

        return ResponseEntity.ok(Map.of("message", "Member access deleted"));
    }

    // 10. Get & Update Shared Layout JSON
    @GetMapping("/homes/{homeId}/layout")
    public ResponseEntity<?> getLayout(@RequestHeader("Authorization") String token, @PathVariable Long homeId) {
        userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        return ResponseEntity.ok(Map.of(
                "homeName", home.getHomeName(),
                "layoutJson", home.getLayoutJson() == null ? "[]" : home.getLayoutJson(),
                "joinCode", home.getJoinCode()
        ));
    }

    @PutMapping("/homes/{homeId}/layout")
    public ResponseEntity<?> updateLayout(@RequestHeader("Authorization") String token,
                                          @PathVariable Long homeId,
                                          @RequestBody Map<String, String> req) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Only Admin can edit layout"));
        }
        home.setLayoutJson(req.get("layoutJson"));
        homeRepo.save(home);
        return ResponseEntity.ok(Map.of("message", "Layout synced to Neon DB"));
    }

    private HomeMember pickBestMembership(Long userId) {
        List<HomeMember> memberships = memberRepo.findAllByUserIdOrderByIdDesc(userId);
        if (memberships.isEmpty()) return null;
        return memberships.stream()
                .filter(m -> "ADMIN".equalsIgnoreCase(m.getRole()) && "APPROVED".equals(m.getStatus()))
                .findFirst()
                .orElseGet(() -> memberships.stream()
                        .filter(m -> "APPROVED".equals(m.getStatus()))
                        .findFirst()
                        .orElse(memberships.get(0)));
    }

    private Map<String, Object> buildAuthResponse(User user, HomeMember member) {
        String respect = switch (user.getGender()) {
            case "MALE" -> "Sir";
            case "FEMALE" -> "Ma'am";
            default -> "Garu";
        };
        Map<String, Object> res = new HashMap<>();
        res.put("userId", user.getId());
        res.put("name", crypto.decrypt(user.getEncryptedName()));
        res.put("gender", user.getGender());
        res.put("respectTitle", respect);
        res.put("token", user.getSessionToken());
        if (member != null) {
            res.put("homeId", member.getHomeId());
            res.put("role", member.getRole());
            res.put("status", member.getStatus());
            homeRepo.findById(member.getHomeId()).ifPresent(h -> {
                res.put("homeName", h.getHomeName());
                res.put("joinCode", h.getJoinCode());
            });
        }
        return res;
    }
}