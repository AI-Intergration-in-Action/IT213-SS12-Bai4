import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SafeSqlValidator {

    // Regex kiểm tra các từ khóa bị cấm và ký tự nguy hiểm
    private static final Pattern FORBIDDEN_PATTERN = Pattern.compile(
            "(?i)\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b|--|/\\*|\\*/|;"
    );

    // Regex kiểm tra mệnh đề LIMIT <N>
    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)");

    /**
     * Kiểm tra và chuẩn hóa câu lệnh SQL trước khi thực thi.
     *
     * @param rawSql Câu lệnh SQL đầu vào
     * @return Câu lệnh SQL an toàn đã qua kiểm duyệt và áp dụng LIMIT
     * @throws SecurityException Nếu vi phạm quy tắc an toàn
     */
    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // Loại bỏ khoảng trắng đầu/cuối
        String sql = rawSql.trim();

        // Quy tắc 1: Bắt buộc bắt đầu bằng từ khóa SELECT (không phân biệt hoa/thường)
        if (!Pattern.compile("(?i)^SELECT\\b").matcher(sql).find()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // Quy tắc 2: Kiểm tra từ khóa cấm và ký tự nguy hiểm
        Matcher forbiddenMatcher = FORBIDDEN_PATTERN.matcher(sql);
        if (forbiddenMatcher.find()) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + forbiddenMatcher.group());
        }

        // Quy tắc 3: Cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);
        if (limitMatcher.find()) {
            int limitValue = Integer.parseInt(limitMatcher.group(1));
            if (limitValue > 100) {
                // Thay thế LIMIT N bằng LIMIT 100 nếu N > 100
                sql = limitMatcher.replaceFirst("LIMIT 100");
            }
            // Nếu limitValue <= 100 thì giữ nguyên
        } else {
            // Chưa có LIMIT -> tự động nối thêm LIMIT 100 vào cuối
            sql = sql + " LIMIT 100";
        }

        return sql;
    }

    // Hàm main dùng để kiểm chứng toàn bộ 5 Test Cases bắt buộc
    public static void main(String[] args) {
        String[] testCases = {
                "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'",
                "select count(*) from deliveries limit 20",
                "SELECT * FROM deliveries LIMIT 5000",
                "DROP TABLE deliveries;",
                "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries"
        };

        for (int i = 0; i < testCases.length; i++) {
            System.out.println("=== Test Case " + (i + 1) + " ===");
            System.out.println("Input:  \"" + testCases[i] + "\"");
            try {
                String result = validateAndSanitize(testCases[i]);
                System.out.println("Output: \"" + result + "\"");
            } catch (SecurityException e) {
                System.out.println("Output: Ném ngoại lệ SecurityException -> " + e.getMessage());
            }
            System.out.println();
        }
    }
}