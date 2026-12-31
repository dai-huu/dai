# Tài liệu các Falco rules

Tài liệu này mô tả bộ rule trong [`falco_rules.yaml`](./falco_rules.yaml). Các rule theo dõi hoạt động hệ thống và container để phát hiện hành vi đáng ngờ liên quan đến truy cập thông tin nhạy cảm, thực thi lệnh, mạng, thay đổi dữ liệu và né tránh phòng thủ.

## Yêu cầu và cách đọc

- Engine tối thiểu: **Falco 0.57.0**.
- Plugin `container` tối thiểu: **0.4.0**.
- Các rule dùng chung macro và list để mô tả syscall, tiến trình, đường dẫn và ngoại lệ. Một số macro `user_known_*` mặc định là `never_true`, tức chưa loại trừ hoạt động nào; cần tùy chỉnh theo môi trường để giảm cảnh báo hợp lệ.
- Nhãn `maturity_stable` biểu thị mức độ trưởng thành của rule. Các tag còn lại chỉ phạm vi (host/container), lĩnh vực phát hiện và tham chiếu MITRE ATT&CK hoặc tiêu chuẩn liên quan.
- Mức ưu tiên trong bảng là `priority` được khai báo trong YAML. Đây là mức ưu tiên cảnh báo, không tự nó khẳng định hoạt động là tấn công.

## Danh sách rule

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **Directory traversal monitored file read** | WARNING | Phát hiện đọc hoặc cố mở file thất bại bằng đường dẫn traversal chứa `../`, nhắm tới `/etc`, thư mục SSH của người dùng/root hoặc tên file `id_rsa`. Loại trừ một số tiến trình shell ở vai trò tiến trình cha. |
| **Read sensitive file trusted after startup** | WARNING | Phát hiện tiến trình máy chủ được nhận diện trong `server_procs` đọc file nhạy cảm sau 5 giây kể từ khi khởi chạy; loại trừ `sshd` và hoạt động đã được khai báo hợp lệ. |
| **Read sensitive file untrusted** | WARNING | Phát hiện tiến trình không nằm trong danh sách tin cậy đọc các file như `/etc/shadow`, `/etc/sudoers`, cấu hình PAM và các file nhạy cảm khác trong `/etc`. Có nhiều ngoại lệ cho công cụ hệ thống, package manager, agent và hoạt động đã được profile. |
| **Run shell untrusted** | NOTICE | Phát hiện ứng dụng/dịch vụ được bảo vệ (ví dụ web server, database, mail server và một số dịch vụ Java) sinh tiến trình shell. Rule có nhiều ngoại lệ cho các workload phổ biến; cần tune theo ứng dụng để hạn chế false positive. |
| **System user interactive** | INFO | Phát hiện tài khoản hệ thống trong danh sách `system_users` chạy tiến trình mới trong phiên tương tác, chẳng hạn tiến trình con của SSH hoặc `login`. |
| **Terminal shell in container** | NOTICE | Phát hiện shell được chạy trong container với TTY gắn kèm, thường gặp khi dùng `kubectl exec`. Có thể dùng như tín hiệu audit và đối chiếu với log Kubernetes Audit. |
| **Contact K8S API Server From Container** | NOTICE | Phát hiện container kết nối tới Kubernetes API Server qua IPv4/IPv6 nếu image không thuộc nhóm workload được cho phép và hoạt động chưa được khai báo hợp lệ. |
| **Netcat Remote Code Execution in Container** | WARNING | Phát hiện `nc` hoặc `ncat` được chạy trong container với tùy chọn thực thi shell/lệnh như `-e`, `-c`, `--exec` hoặc `--sh-exec`. |
| **Search Private Keys or Passwords** | WARNING | Phát hiện `grep` tìm chuỗi liên quan private key/mật khẩu hoặc `find` tìm tên các khóa SSH như `id_rsa`, `id_ed25519`. Việc tìm kiếm mở rộng các từ như `pass`, `ssh`, `user` đang tắt mặc định. |
| **Clear Log Activities** | WARNING | Phát hiện mở file log với cờ `O_TRUNC`, có thể dùng để xóa dấu vết. Rule loại trừ một số hoạt động của containerd, image logging tin cậy và file được cho phép. |
| **Remove Bulk Data from Disk** | WARNING | Phát hiện chạy `shred`, `mkfs` hoặc `mke2fs`, có khả năng xóa dữ liệu hàng loạt hoặc làm gián đoạn hệ thống. |
| **Create Symlink Over Sensitive Files** | WARNING | Phát hiện tạo symbolic link trỏ tới file hoặc thư mục nhạy cảm trong danh sách như `/etc/shadow`, `/etc/sudoers`, `/etc`, `/root` hoặc `/`. |
| **Create Hardlink Over Sensitive Files** | WARNING | Phát hiện tạo hard link từ một file nhạy cảm có trong `sensitive_file_names`. |
| **Packet socket created in container** | NOTICE | Phát hiện container tạo socket `AF_PACKET` ở tầng mạng thấp; có thể liên quan tới sniffing, giả mạo ARP hoặc leo thang đặc quyền. |
| **Redirect STDOUT/STDIN to Network Connection in Container** | NOTICE | Phát hiện syscall `dup`, `dup2` hoặc `dup3` chuyển một trong các luồng chuẩn stdin/stdout/stderr sang kết nối IPv4/IPv6 trong container; hành vi này có thể xuất hiện trong reverse shell. |
| **Linux Kernel Module Injection Detected** | WARNING | Phát hiện container nạp kernel module bằng `init_module`/`finit_module` khi có capability `SYS_MODULE`, trừ image được cho phép. |
| **Debugfs Launched in Privileged Container** | WARNING | Phát hiện chạy `debugfs` bên trong container privileged. |
| **Detect release_agent File Container Escapes** | CRITICAL | Phát hiện ghi vào file `release_agent` từ container khi tiến trình có quyền root hoặc `CAP_DAC_OVERRIDE`, đồng thời có `CAP_SYS_ADMIN`; hành vi có thể nhằm thoát container. |
| **PTRACE attached to process** | WARNING | Phát hiện các yêu cầu `ptrace` có thể gắn vào hoặc sửa tiến trình khác, như `PTRACE_ATTACH`, `PTRACE_SEIZE`, `PTRACE_POKETEXT` và `PTRACE_SETREGS`. |
| **PTRACE anti-debug attempt** | NOTICE | Phát hiện `PTRACE_TRACEME`, thường được chương trình dùng để ngăn debugger gắn vào tiến trình và có thể là dấu hiệu né tránh phân tích. |
| **Find AWS Credentials** | WARNING | Phát hiện `grep` tìm các tên trường AWS access key/secret/session token hoặc `find` tìm đường dẫn `.aws/credentials`. |
| **Execution from /dev/shm** | WARNING | Phát hiện thực thi binary hoặc lệnh từ `/dev/shm`; loại trừ image privileged và image tin cậy được khai báo. |
| **Drop and execute new binary in container** | CRITICAL | Phát hiện container thực thi binary thuộc upper layer của filesystem, thường là binary không có trong image gốc. Có thể loại trừ image hoặc hoạt động hợp lệ đã được profile. |
| **Disallowed SSH Connection Non Standard Port** | NOTICE | Phát hiện kết nối SSH outbound qua TCP tới một trong các cổng không chuẩn được liệt kê: `80`, `8080`, `88`, `443`, `8443`, `53`, `4444`. |
| **Fileless execution via memfd_create** | CRITICAL | Phát hiện tiến trình thực thi binary từ bộ nhớ bằng `memfd_create`, trừ các tiến trình đã được thêm vào danh sách cho phép. |

## Macro, list và điểm cần tùy chỉnh

Các cấu trúc dùng chung đáng chú ý:

- **Nhận diện syscall và tiến trình:** `open_read`, `open_write`, `open_file_failed`, `spawned_process`, `create_symlink`, `create_hardlink`, `kernel_module_load` và `dup`.
- **Nhóm file/tiến trình:** `sensitive_files`, `shell_binaries`, `server_procs`, `package_mgmt_binaries`, `user_mgmt_binaries` cùng các list binary của dịch vụ.
- **Bối cảnh container:** macro `container` xác định event thuộc container; các list như `falco_privileged_images`, `trusted_images` và `k8s_containers` giúp nhận diện workload được tin cậy.
- **Template cho ngoại lệ:** các macro/list như `user_known_read_sensitive_files_activities`, `user_known_shell_spawn_binaries`, `user_known_contact_k8s_api_server_activities`, `allowed_clear_log_files` và `known_drop_and_execute_containers` được dành để bổ sung ngoại lệ phù hợp môi trường.
- **Placeholder `never_true`:** các macro như `never_true`, `user_known_*` và một số điều kiện tùy chọn mặc định không làm rule loại trừ event nào. Có thể override chúng trong cấu hình tùy biến thay vì sửa trực tiếp logic rule.

Trước khi đưa vào vận hành, nên kiểm tra lại danh sách tiến trình, image, file log, cổng SSH và các ngoại lệ theo workload thực tế. Đặc biệt, các rule hành vi rộng như **Run shell untrusted**, **Read sensitive file untrusted** và **Terminal shell in container** có thể cần tune để cân bằng độ bao phủ và số lượng cảnh báo.