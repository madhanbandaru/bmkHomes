package com.bmk.smarthome.controller;


import com.bmk.smarthome.model.Home;
import com.bmk.smarthome.model.HomeMember;
import com.bmk.smarthome.model.User;
import com.bmk.smarthome.repository.HomeMemberRepository;
import com.bmk.smarthome.repository.HomeRepository;
import com.bmk.smarthome.repository.UserRepository;
import com.bmk.smarthome.util.CryptoUtil;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.*;

import static jdk.internal.org.jline.reader.impl.LineReaderImpl.CompletionType.List;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class SmartHomeController {

    private final UserRepository userRepo;
    private final HomeRepository homeRepo;
    private final HomeMemberRepository memberRepo;
    private final CryptoUtil crypto;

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
        String emailHash = crypto.sha256(req.get("email"));
        if (userRepo.findByEmailHash(emailHash).isPresent()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Email already registered"));
        }

        User user = new User();
        user.setEncryptedName(crypto.encrypt(req.get("name")));
        user.setEncryptedEmail(crypto.encrypt(req.get("email")));
        user.setEmailHash(emailHash);
        user.setPasswordHash(crypto.hashPassword(req.get("password")));
        user.setGender(req.getOrDefault("gender", "OTHER").toUpperCase());
        user.setSessionToken(UUID.randomUUID().toString());
        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);

        return ResponseEntity.ok(buildAuthResponse(user, null));
    }

    // 3. Login
    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> req) {
        String emailHash = crypto.sha256(req.get("email"));
        Optional<User> opt = userRepo.findByEmailHash(emailHash);

        if (opt.isEmpty() || !crypto.verifyPassword(req.get("password"), opt.get().getPasswordHash())) {
            return ResponseEntity.status(401).body(Map.of("error", "Invalid email or password"));
        }

        User user = opt.get();
        Optional<HomeMember> membership = memberRepo.findByUserId(user.getId());

        // Admin approval lekapothe login block
        if (membership.isPresent() && !membership.get().getStatus().equals("APPROVED")) {
            return ResponseEntity.status(403).body(Map.of(
                    "error", "Admin approval pending or access revoked",
                    "status", membership.get().getStatus()
            ));
        }

        user.setSessionToken(UUID.randomUUID().toString());
        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);

        return ResponseEntity.ok(buildAuthResponse(user, membership.orElse(null)));
    }

    // 4. Check Access (Auto-Logout if Admin revoked or forced logout)
    @GetMapping("/auth/check-access")
    public ResponseEntity<?> checkAccess(@RequestHeader("Authorization") String token) {
        Optional<User> opt = userRepo.findBySessionToken(token);
        if (opt.isEmpty()) {
            return ResponseEntity.status(401).body(Map.of("error", "Session expired or logged out by Admin"));
        }

        User user = opt.get();
        Optional<HomeMember> membership = memberRepo.findByUserId(user.getId());
        if (membership.isPresent() && !membership.get().getStatus().equals("APPROVED")) {
            return ResponseEntity.status(403).body(Map.of("error", "Access revoked by Admin"));
        }

        user.setLastActiveAt(LocalDateTime.now());
        userRepo.save(user);
        return ResponseEntity.ok(Map.of("status", "ACTIVE"));
    }

    // 5. Create Home (User becomes ADMIN)
    @PostMapping("/homes/create")
    public ResponseEntity<?> createHome(@RequestHeader("Authorization") String token,
                                        @RequestBody Map<String, String> req) {
        User user = userRepo.findBySessionToken(token).orElseThrow();
        String code = "BMK-" + (1000 + new Random().nextInt(9000));

        Home home = new Home();
        home.setHomeName(req.getOrDefault("homeName", "My Smart Home"));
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

        return ResponseEntity.ok(Map.of("homeId", home.getId(), "joinCode", code, "role", "ADMIN"));
    }

    // 6. Join Home (Creates PENDING request & logs user out until Admin approves)
    @PostMapping("/homes/join")
    public ResponseEntity<?> joinHome(@RequestHeader("Authorization") String token,
                                      @RequestBody Map<String, String> req) {
        User user = userRepo.findBySessionToken(token).orElseThrow();
        Optional<Home> homeOpt = homeRepo.findByJoinCode(req.get("joinCode").toUpperCase());
        if (homeOpt.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid Home Code"));
        }

        HomeMember member = new HomeMember();
        member.setHomeId(homeOpt.get().getId());
        member.setUserId(user.getId());
        member.setRole("MEMBER");
        member.setStatus("PENDING");
        memberRepo.save(member);

        // Clear session until Admin approves
        user.setSessionToken(null);
        userRepo.save(user);

        return ResponseEntity.ok(Map.of("message", "Request sent to Admin. Wait for approval."));
    }

    // 7. Admin: View All Active & Pending Members
    @GetMapping("/homes/{homeId}/members")
    public ResponseEntity<?> getMembers(@RequestHeader("Authorization") String token, @PathVariable Long homeId) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Admin only"));
        }

        var result = new ArrayList<>();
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
        return ResponseEntity.ok(result);
    }

    // 8. Admin: Approve / Reject / Force Logout / Revoke Member
    @PutMapping("/homes/{homeId}/members/{targetUserId}")
    public ResponseEntity<?> manageMember(@RequestHeader("Authorization") String token,
                                          @PathVariable Long homeId,
                                          @PathVariable Long targetUserId,
                                          @RequestBody Map<String, String> req) {
        User admin = userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        if (!home.getAdminId().equals(admin.getId())) {
            return ResponseEntity.status(403).body(Map.of("error", "Admin only"));
        }

        String action = req.get("action"); // APPROVE, FORCE_LOGOUT, REVOKE
        HomeMember member = memberRepo.findByHomeIdAndUserId(homeId, targetUserId).orElseThrow();
        User targetUser = userRepo.findById(targetUserId).orElseThrow();

        if ("APPROVE".equals(action)) {
            long count = memberRepo.countByHomeIdAndStatus(homeId, "APPROVED");
            if (count >= 10) {
                return ResponseEntity.badRequest().body(Map.of("error", "Max 10 members limit reached"));
            }
            member.setStatus("APPROVED");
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

        return ResponseEntity.ok(Map.of("message", "Action " + action + " completed"));
    }

    // 9. Get & Update Shared Layout JSON
    @GetMapping("/homes/{homeId}/layout")
    public ResponseEntity<?> getLayout(@RequestHeader("Authorization") String token, @PathVariable Long homeId) {
        userRepo.findBySessionToken(token).orElseThrow();
        Home home = homeRepo.findById(homeId).orElseThrow();
        return ResponseEntity.ok(Map.of("layoutJson", home.getLayoutJson(), "joinCode", home.getJoinCode()));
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
        }
        return res;
    }
}