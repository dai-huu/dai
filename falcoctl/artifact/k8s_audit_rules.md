# Tài liệu các Kubernetes Audit Rules

Tài liệu này mô tả bộ rule trong [`k8s_audit_rules.yaml`](./k8s_audit_rules.yaml). Các rule phân tích Kubernetes audit events để theo dõi danh tính người dùng, thay đổi workload và quyền RBAC, truy cập dữ liệu nhạy cảm, cũng như hoạt động của node và ingress.

## Yêu cầu và cách đọc

- Falco engine tối thiểu: **15**.
- Plugin chính: `k8saudit` **0.18.0**; các lựa chọn thay thế theo nền tảng là `k8saudit-aks` **0.6.0**, `k8saudit-eks` **0.12.0**, `k8saudit-gke` **0.9.0** hoặc `k8saudit-ovh` **0.6.0**.
- Plugin `json` tối thiểu: **0.7.0**.
- Phần lớn rule dùng macro `kevt`, chỉ xử lý audit event ở stage `ResponseComplete`. Rule **Attach/Exec Pod** dùng `kevt_started` (`ResponseStarted`) để ghi nhận yêu cầu ngay khi bắt đầu.
- Macro `response_successful` kiểm tra mã phản hồi bắt đầu bằng `2`. Một số rule phát hiện request bất kể kết quả; các rule activity thông thường chỉ ghi nhận thao tác thành công.
- Tất cả rule đều có `source: k8s_audit`; đa số mang tag `k8s`. Mức ưu tiên trong bảng lấy từ `priority` trong YAML và không tự kết luận một event là hoạt động độc hại.

## Danh tính và truy cập tương tác

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **Disallowed K8s User** | WARNING | Phát hiện thao tác Kubernetes ở `ResponseComplete` từ người dùng không bắt đầu bằng `system:` và không thuộc allowlist chung hoặc allowlist EKS. Điều kiện không yêu cầu thao tác thành công. |
| **Anonymous Request Allowed** | WARNING | Phát hiện request của `system:anonymous` được cho phép, ngoại trừ các URI health check `/healthz`, `/livez`, `/readyz`. |
| **Attach/Exec Pod** | NOTICE | Phát hiện yêu cầu `exec` hoặc `attach` vào pod, qua subresource `exec`/`attach`, tại stage `ResponseStarted`. Không phân biệt pod privileged; cần tune bằng `user_known_exec_pod_activities`. |
| **port-forward** | NOTICE | Phát hiện event có subresource `portforward`, trừ hoạt động được khai báo trong `user_known_portforward_activities`. Điều kiện của rule này không dùng macro stage `kevt`. |
| **EphemeralContainers Created** | NOTICE | Phát hiện create/update/patch subresource `ephemeralcontainers` của pod. Chỉ hoạt động khi Kubernetes bật feature gate `EphemeralContainers`; có thể tune bằng `user_known_pod_debug_activities`. |
| **Full K8s Administrative Access** | WARNING | Phát hiện thao tác của người dùng không phải `system:` có tên nằm trong danh sách các tài khoản admin mặc định. Rule bị vô hiệu hóa theo cấu hình mặc định bởi `allowed_full_admin_users`; cần chủ động override macro để bật và điều chỉnh danh sách. |

## Tạo workload, cấu hình pod và namespace

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **Create Disallowed Pod** | WARNING | Phát hiện request tạo pod có image không thuộc nhóm được phép. Tuy nhiên, `allowed_k8s_containers` mặc định luôn đúng nên rule không phát hiện image nào cho đến khi macro được override bằng chính sách allowlist. |
| **Create Privileged Pod** | WARNING | Phát hiện request tạo pod có container, init container hoặc ephemeral container bật `privileged`; loại trừ image repository nằm trong `k8s_audit_privileged_images`. |
| **Create Sensitive Mount Pod** | WARNING | Phát hiện pod mount host path nhạy cảm như `/proc`, `/`, `/etc`, `/root`, socket Docker/CRI/containerd, thư mục kubelet hoặc manifest Kubernetes; loại trừ image trong `k8s_audit_sensitive_mount_images`. |
| **Create HostNetwork Pod** | WARNING | Phát hiện request tạo pod dùng network namespace của host, trừ image trong `k8s_audit_hostnetwork_images`. |
| **Create HostPid Pod** | WARNING | Phát hiện request tạo pod dùng PID namespace của host. Allowlist `k8s_audit_hostpid_images` mặc định rỗng. |
| **Create HostIPC Pod** | WARNING | Phát hiện request tạo pod dùng IPC namespace của host. Allowlist `k8s_audit_hostipc_images` mặc định rỗng. |
| **Create NodePort Service** | WARNING | Phát hiện request tạo Service kiểu `NodePort`, trừ hoạt động được thêm vào `user_known_node_port_service`. |
| **Create/Modify Configmap With Private Credentials** | WARNING | Phát hiện tạo, cập nhật hoặc patch ConfigMap có nội dung request chứa các chuỗi như `aws_access_key_id`, `aws_s3_access_key_id`, `password` hoặc `passphrase`. |
| **Create Disallowed Namespace** | WARNING | Phát hiện request tạo namespace không nằm trong `allowed_namespaces` (mặc định gồm `kube-system`, `kube-public`, `default`). |
| **Pod Created in Kube Namespace** | WARNING | Phát hiện tạo pod trong `kube-system` hoặc `kube-public` nếu image không nằm trong các allowlist image tương ứng. |
| **Service Account Created in Kube Namespace** | WARNING | Phát hiện tạo thành công service account trong `kube-system` hoặc `kube-public`, trừ tên service account có trong danh sách controller tin cậy hoặc `user_known_sa_list`. |

## Role, binding và đặc quyền

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **System ClusterRole Modified/Deleted** | WARNING | Phát hiện tạo/cập nhật/patch hoặc xóa Role hay ClusterRole có tên bắt đầu bằng `system:`, ngoại trừ `system:coredns` và `system:managed-certificate-controller`. |
| **Attach to cluster-admin Role** | WARNING | Phát hiện tạo ClusterRoleBinding gán role `cluster-admin`. |
| **ClusterRole With Wildcard Created** | WARNING | Phát hiện tạo Role hoặc ClusterRole có wildcard `*` trong danh sách resource hoặc verb. |
| **ClusterRole With Write Privileges Created** | NOTICE | Phát hiện tạo Role hoặc ClusterRole có verb ghi như `create`, `update`, `patch`, `delete` hoặc `deletecollection`. |
| **ClusterRole With Pod Exec Created** | WARNING | Phát hiện tạo Role hoặc ClusterRole có quyền trên resource `pods/exec`. |

## Theo dõi hoạt động Kubernetes thành công

Các rule dưới đây được điều khiển chung bởi `consider_activity_events` (mặc định bật) và chỉ ghi nhận thao tác thành công. Chúng cung cấp dấu vết audit cho các thao tác tạo/xóa tài nguyên, không nhất thiết biểu thị sự cố.

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **K8s Deployment Created** | INFO | Tạo Deployment thành công. |
| **K8s Deployment Deleted** | INFO | Xóa Deployment thành công. |
| **K8s Service Created** | INFO | Tạo Service thành công. |
| **K8s Service Deleted** | INFO | Xóa Service thành công. |
| **K8s ConfigMap Created** | INFO | Tạo ConfigMap thành công. |
| **K8s ConfigMap Deleted** | INFO | Xóa ConfigMap thành công. |
| **K8s Namespace Created** | INFO | Tạo namespace thành công. |
| **K8s Namespace Deleted** | INFO | Người dùng không thuộc nhóm `system:` xóa namespace thành công. |
| **K8s Serviceaccount Created** | INFO | Tạo service account thành công. |
| **K8s Serviceaccount Deleted** | INFO | Xóa service account thành công. |
| **K8s Role Created** | INFO | Tạo Role thành công. |
| **K8s Role Deleted** | INFO | Xóa Role thành công. |
| **K8s ClusterRole Created** | INFO | Tạo ClusterRole thành công. |
| **K8s ClusterRole Deleted** | INFO | Xóa ClusterRole thành công. |
| **K8s RoleBinding Created** | INFO | Tạo RoleBinding thành công. |
| **K8s RoleBinding Deleted** | INFO | Xóa RoleBinding thành công. |
| **K8s ClusterRoleBinding Created** | INFO | Tạo ClusterRoleBinding thành công. |
| **K8s ClusterRoleBinding Deleted** | INFO | Xóa ClusterRoleBinding thành công. |
| **K8s Secret Created** | INFO | Người dùng không thuộc nhóm `system:` tạo Secret thành công trong namespace khác `kube-system`. |
| **K8s Secret Deleted** | INFO | Người dùng không thuộc nhóm `system:` xóa Secret thành công trong namespace khác `kube-system`. |
| **K8s Secret Get Successfully** | ERROR | Phát hiện đọc Secret thành công. Điều kiện rule không giới hạn namespace hoặc loại người dùng, dù phần mô tả trong YAML nói service account token được loại trừ. |
| **K8s Secret Get Unsuccessfully Tried** | WARNING | Phát hiện request đọc Secret không thành công. Điều kiện cũng không giới hạn namespace hoặc loại người dùng. |

## Event tổng quát, ingress và node

| Rule | Mức ưu tiên | Mô tả điều kiện phát hiện |
|---|---|---|
| **All K8s Audit Events** | DEBUG | Ghi lại mọi audit event ở `ResponseComplete`. Rule bị tắt mặc định vì `consider_all_events` mặc định là `k8s_audit_never_true`; bật macro này có thể tạo lượng log lớn. |
| **Ingress Object without TLS Certificate Created** | WARNING | Phát hiện tạo Ingress thành công mà không có cấu hình TLS trong `spec.tls`. Rule mang thêm tag `network`. |
| **Untrusted Node Successfully Joined the Cluster** | ERROR | Phát hiện tạo node thành công nếu tên node không nằm trong `allowed_k8s_nodes`. Rule bị tắt mặc định bởi `allow_all_k8s_nodes` đang luôn đúng. |
| **Untrusted Node Unsuccessfully Tried to Join the Cluster** | WARNING | Phát hiện request tạo node không thành công nếu tên node không nằm trong `allowed_k8s_nodes`. Rule cũng bị tắt mặc định bởi `allow_all_k8s_nodes`. |

## Macro và cấu hình cần lưu ý

- **Stage và kết quả:** `kevt` chọn `ResponseComplete`, `kevt_started` chọn `ResponseStarted`, còn `response_successful` nhận diện mã phản hồi 2xx.
- **Danh tính và ngoại lệ:** `allowed_k8s_users`, `eks_allowed_k8s_users`, `allowed_namespaces`, `allowed_kube_namespace_image_list`, `k8s_audit_privileged_images` và các macro `user_known_*` là những điểm tùy chỉnh chính.
- **Rule có mặc định tắt hoặc không hạn chế:** `allowed_k8s_containers` mặc định luôn đúng nên chưa giới hạn image của pod; `allow_all_k8s_nodes` và `allowed_full_admin_users` mặc định luôn đúng nên các rule node/admin tương ứng bị tắt; `consider_all_events` mặc định luôn sai nên rule ghi tất cả audit event bị tắt.
- **Activity stream:** `consider_activity_events` mặc định luôn đúng. Có thể override macro để tắt nhóm rule INFO theo dõi tạo/xóa tài nguyên thành công.
- **Kiểm tra trước khi triển khai:** rà soát user và service account hợp lệ, image được phép, host path, namespace, node name, các thao tác exec/port-forward và việc ghi nhận Secret theo chính sách của cluster. Các thay đổi allowlist nên được thực hiện trong cấu hình tùy biến thay vì sửa trực tiếp rule gốc.