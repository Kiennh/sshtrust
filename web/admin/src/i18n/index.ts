import i18n from 'i18next';

export const resources = {
  vi: {
    translation: {
      app: {
        title: 'SSHTrust - Quản trị',
        admin: 'Quản trị viên',
        primaryNav: 'Chính',
        breadcrumb: 'Vị trí hiện tại',
      },
      language: {
        label: 'Ngôn ngữ',
        vi: 'Tiếng Việt',
        en: 'English',
      },
      auth: {
        checking: 'Đang kiểm tra phiên đăng nhập…',
        redirecting: 'Đang chuyển tới Keycloak để đăng nhập…',
        signedOut: 'Đã đăng xuất',
        signInAgain: 'Đăng nhập lại',
        signInFailed: 'Không đăng nhập được',
        retrySignIn: 'Thử đăng nhập lại',
        noAccess: 'Không có quyền truy cập',
        notAdmin: 'Tài khoản {{username}} không thuộc nhóm quản trị của SSHTrust. Liên hệ quản trị viên nếu bạn cần quyền này.',
        signOut: 'Đăng xuất',
        reauthNotice: 'Đã xác thực lại — hãy thực hiện lại thao tác.',
        closeNotice: 'Đóng thông báo',
        reauthRejected: 'CA đã từ chối thao tác vì lần đăng nhập gần nhất quá cũ.',
        reauthPopup: 'Một cửa sổ Keycloak sẽ mở để bạn nhập lại thông tin đăng nhập. Dữ liệu đang nhập được giữ nguyên; đăng nhập xong thao tác sẽ tự chạy tiếp. Quyền nâng cao chỉ tồn tại ngắn hạn trong bộ nhớ của trang này.',
        reauthRedirect: 'Bạn sẽ được chuyển tới Keycloak để nhập lại thông tin đăng nhập. Dữ liệu đang nhập trong form không được giữ lại; sau khi quay về hãy thực hiện lại thao tác.',
      },
      nav: {
        servers: 'Servers',
        serverGroups: 'Nhóm server',
        grants: 'Quyền',
        users: 'Người dùng',
        devices: 'Thiết bị',
        certs: 'Chứng chỉ',
        hostAllow: 'Host cert',
        audit: 'Log truy cập',
      },
      common: {
        close: 'Đóng',
        retry: 'Thử lại',
        loading: 'Đang tải…',
        unknownError: 'Đã xảy ra lỗi không xác định.',
        invalidConfig: 'Cấu hình chưa hợp lệ',
        pageNotFound: 'Không tìm thấy trang.',
        notFound: 'Không tìm thấy.',
        duplicate: 'Dữ liệu bị trùng.',
        caError: 'Lỗi từ CA (HTTP {{status}}).',
        caInvalidResponse: 'CA trả dữ liệu không hợp lệ.',
        networkError: 'Không kết nối được tới CA. Kiểm tra mạng, địa chỉ CA và cấu hình CORS.',
        retryable: 'Thử lại',
      },
      status: {
        pending: 'Chờ duyệt',
        active: 'Hoạt động',
        revoked: 'Đã thu hồi',
        expired: 'Hết hạn',
        disabled: 'Đã vô hiệu hóa',
      },
      errors: {
        reauth_required: 'Thao tác này cần xác thực lại: hãy đăng nhập lại rồi thực hiện lại.',
        unauthorized: 'Phiên đăng nhập đã hết hạn hoặc không hợp lệ. Vui lòng đăng nhập lại.',
        forbidden: 'Bạn không đủ quyền thực hiện thao tác này.',
        device_not_found: 'Không tìm thấy thiết bị với ID này (sai ID hoặc thiết bị không còn). Chọn lại từ danh sách thiết bị.',
        device_revoked: 'Thiết bị này đã bị thu hồi nên không thể cấp quyền. Hãy chọn thiết bị khác.',
        grant_duplicate_device: 'Thiết bị này đã có quyền vào account đó của server (trùng server, account và thiết bị).',
        keycloak_forbidden: 'Tài khoản quản trị chưa đủ quyền trên Keycloak: cần {{needed}}. Nhờ quản trị Keycloak cấp quyền rồi đăng nhập lại. Chi tiết từ CA: {{detail}}',
        keycloak_need_directory: 'vai trò view-users của client realm-management',
        keycloak_need_clients: 'vai trò manage-clients của client realm-management',
        auth_time_missing: 'Access token thiếu claim auth_time nên CA không xác định được thời điểm đăng nhập. Báo quản trị hệ thống. Chi tiết từ CA: {{detail}}',
        portal_token_overprivileged: 'Cấu hình Keycloak chưa an toàn: token portal thường đang mang quyền realm-management. Gỡ quyền khỏi portal và chỉ gán cho client nâng quyền. Chi tiết từ CA: {{detail}}',
        fallback: 'Đã xảy ra lỗi. {{message}}',
      },
      codeErrors: {
        policy_denied: 'Thao tác bị từ chối theo chính sách.',
        bad_request: 'Yêu cầu không hợp lệ.',
        not_found: 'Không tìm thấy tài nguyên.',
        conflict: 'Dữ liệu bị xung đột.',
        internal: 'CA gặp lỗi nội bộ.',
      },
      portal: {
        search: 'Tìm kiếm',
        all: 'Tất cả',
        filter: 'Lọc',
        view: 'Xem',
        add: 'Thêm',
        save: 'Lưu',
        delete: 'Xóa',
        remove: 'Gỡ',
        cancel: 'Hủy',
        next: 'Sau',
        previous: 'Trước',
        loadMore: 'Tải thêm',
        loading: 'Đang tải…',
        noResults: 'Không có kết quả phù hợp.',
        noData: 'Chưa có dữ liệu.',
        expired: 'hết hạn',
        notExpired: 'không hết hạn',
        active: 'hiệu lực',
        revoked: 'đã thu hồi',
        users: 'Người dùng',
        device: 'Thiết bị',
        devices: 'Thiết bị',
        server: 'Server',
        servers: 'Servers',
        account: 'Account',
        reason: 'Lý do',
        createdBy: 'Tạo bởi',
        status: 'Trạng thái',
        time: 'Thời gian',
        environment: 'Môi trường',
        name: 'Tên',
        hostname: 'Hostname',
        certificate: 'Chứng chỉ',
        certificates: 'Chứng chỉ',
        details: 'Chi tiết',
        audit: 'Log truy cập',
        dangerousConfirm: 'Đây là thao tác nguy hiểm. Hãy kiểm tra kỹ trước khi xác nhận.',
        edit: 'Sửa',
        page: 'Trang {{page}}',
        count: '{{count}}',
      },
      pages: {
        servers: { title: 'Servers', create: 'Tạo server', searchPlaceholder: 'tên, hostname, mô tả, account…', noServers: 'Chưa có server nào.', noMatch: 'Không có server khớp bộ lọc.', connected: 'kết nối:', unassigned: 'chưa gán', filterTag: 'Lọc theo tag {{tag}}' },
        devices: { title: 'Thiết bị', owner: 'Chủ sở hữu (username hoặc sub, khớp chính xác)', deviceLog: 'Xem log của thiết bị', approve: 'Duyệt', attest: 'Xác nhận phần cứng', reattest: 'Xác nhận lại phần cứng', revoke: 'Thu hồi', delete: 'Xoá hẳn', approveTitle: 'Duyệt thiết bị', revokeTitle: 'Thu hồi thiết bị', all: 'Tất cả', noMatch: 'Không có thiết bị khớp bộ lọc.', unknownOwner: 'không rõ chủ' },
        grants: { title: 'Quyền (Grants)', add: 'Thêm quyền', byServer: 'Theo server', bySubject: 'Theo chủ thể / mục tiêu', delete: 'Xóa quyền', selectServer: '- chọn server -', noServer: 'Chọn một server để xem ma trận quyền (account x chủ thể).', noGrants: 'Chưa có quyền nào được cấp.', noSubjectGrants: 'Không có quyền nào cấp cho chủ thể này.', noTargetGrants: 'Không có quyền nào khớp mục tiêu này.', subjectType: 'Loại', target: 'Mục tiêu', pageSize: 'Số quyền mỗi trang', expired: 'hết hạn', grant: 'Cấp quyền', deletedPrefix: 'Đã xóa quyền.', noAccounts: 'Server chưa có account. Thêm account ở trang chi tiết server.', noServerGrants: 'Chưa có quyền nào trên server này.', noReason: 'không có lý do', cellTitle: '{{subject}}: {{reason}} - cấp bởi {{createdBy}} lúc {{time}}. Bấm để xóa.', expiresAt: 'đến {{time}}', addAria: 'Cấp {{subject}} vào {{account}}', matrixLegend: '✓ = có quyền (bấm để xóa); + = chưa có (bấm để cấp). Quyền hết hạn bị làm mờ.', matrixDescription: 'Ma trận chỉ gồm quyền nhắm đúng server này. Quyền theo nhóm server, tag hoặc "Mọi người dùng" phủ server này xem ở tab "Theo chủ thể / mục tiêu".', firstGrant: 'Cấp quyền đầu tiên', chooseSubjectType: 'Chọn loại chủ thể.', chooseSubjectBeforeName: 'Chọn loại chủ thể trước khi nhập tên.', subjectUser: 'Người dùng', subjectGroup: 'Nhóm (group Keycloak)', subjectRole: 'Role (realm role Keycloak)', subjectDevice: 'Thiết bị', subjectEveryone: 'Mọi người dùng', accountTargetHint: 'account:server, hoặc account của mọi server thuộc nhóm/tag', accountTarget: 'Account : Mục tiêu', grantedTo: 'Được cấp cho', subjectLabelGroup: 'Tên nhóm, ngay dưới /ssh/ (tùy chọn)', subjectLabelRole: 'Tên realm role (tùy chọn)', subjectLabelUser: 'Username (tùy chọn)', subjectLabelDevice: 'ID thiết bị, 32 ký tự hex (tùy chọn)', subjectLabelEveryone: 'Chủ thể (không có tên cụ thể)', subjectLabelAny: 'Chủ thể (tùy chọn)', subjectPlaceholderAny: 'Để trống để xem mọi chủ thể; chọn loại để lọc theo tên chính xác', subjectPlaceholderType: 'Để trống để xem mọi chủ thể của loại này', targetServer: 'Một server', targetGroup: 'Nhóm server', targetTag: 'Tag', serverGroup: 'Nhóm server', allGroups: 'Mọi nhóm', tag: 'Tag', allTags: 'Mọi tag', userDescriptionBefore: 'Chỉ gồm quyền cấp trực tiếp cho username này. Quyền cấp cho thiết bị của người dùng lọc ở loại "Thiết bị"; quyền theo nhóm hoặc role Keycloak xem ở', userPage: 'trang người dùng', userDescriptionAfter: '(cert còn hạn) hoặc tìm theo nhóm/role.', deviceDescription: 'Chỉ gồm quyền cấp riêng cho thiết bị này: chỉ cert cấp cho đúng thiết bị này mang các principal đó.', everyoneDescription: 'Quyền cấp cho MỌI người dùng đã xác thực. Không áp dụng cho server prod, account root hay principal nhạy cảm.', expiredOnPage: '{{count}} đã hết hạn trên trang này', noTypedGrants: 'Chưa có quyền nào cấp cho {{subjectType}}.', noTypedTargetGrants: 'Chưa có quyền nào cấp cho {{subjectType}} với mục tiêu này.', subjectShort: { user: 'người dùng', group: 'nhóm', role: 'role', device: 'thiết bị', everyone: 'mọi người dùng' } },
        users: { title: 'Người dùng', searchPlaceholder: 'username hoặc sub', noUsers: 'Không có người dùng.', accessLog: 'Log truy cập', allCerts: 'Mọi chứng chỉ', revoke: 'Thu hồi người dùng', unknownSub: 'chưa biết (người dùng chưa đăng ký thiết bị)', directGrants: 'Quyền trực tiếp', liveCerts: 'Chứng chỉ còn hạn', noGrants: 'Không có quyền cấp trực tiếp.', noCerts: 'Không có cert còn hạn.', accessDescription: 'Chỉ hiện quyền cấp trực tiếp cho username và quyền cấp riêng cho các thiết bị của người dùng. Quyền cấp theo nhóm Keycloak được đánh giá khi CA nhận token; xem các chứng chỉ còn hạn bên dưới để biết quyền thực tế.', username: 'Username', subject: 'Sub', devices: 'Thiết bị (hoạt động / tổng)', lastSeen: 'Lần cuối thấy', directDevice: 'chỉ thiết bị này', noExpiry: 'không hết hạn', sensitive: 'nhạy cảm (MFA)', hardwareRequired: 'cần khóa phần cứng', manage: 'Quản lý quyền của người dùng này', deviceSection: 'Thiết bị', noDevices: 'Chưa có thiết bị.', revokeResult: 'Đã thu hồi mọi thiết bị và chứng chỉ của {{username}}.', revokeConfirm: 'Thu hồi toàn bộ thiết bị và chứng chỉ của {{username}} (sub: {{subs}}).', revokeRule1: 'Mọi thiết bị của người dùng chuyển sang đã thu hồi; cert còn hạn bị đưa vào KRL.', revokeRule2: 'Phiên SSH mới bằng cert cũ bị chặn; người dùng phải đăng ký lại thiết bị.', revokeRule3: 'Không xóa quyền (grant) của người dùng.' },
        certs: { title: 'Chứng chỉ đã cấp', exactUser: 'Người dùng (chính xác)', serverName: 'Server (tên)', activeOnly: 'Chỉ cert đang hiệu lực', certLog: 'Xem log của cert', noMatch: 'Không có chứng chỉ khớp bộ lọc.' },
        audit: { title: 'Log truy cập (Audit)', refresh: 'Làm mới', export: 'Xuất CSV', exporting: 'Đang xuất…', result: 'Kết quả', range: 'Khoảng thời gian', from: 'Từ', toExclusive: 'Đến (không gồm)', actionGroup: 'Nhóm hành động (không chọn = tất cả)', lookup: 'Tra cứu', clear: 'Xóa bộ lọc', noMatch: 'Không có sự kiện khớp bộ lọc.', loaded: '{{count}} sự kiện đã tải', more: ' (còn nữa)', unverified: 'chưa xác minh', collapse: 'Thu gọn chi tiết', expand: 'Xem chi tiết', eventId: 'ID sự kiện', targetObject: 'Đối tượng', actor: 'Người thực hiện', userSub: 'Sub người dùng', exportRows: 'Đã xuất {{count}} dòng.', truncated: 'Kết quả bị cắt', continueExport: 'Xuất tiếp phần sau' },
        hostAllow: { title: 'Hostname được phép cấp host certificate', addPattern: 'Thêm mẫu', adding: 'Đang thêm…', placeholder: '*.prod.evg.internal hoặc ads3.evg.internal', pattern: 'Mẫu', source: 'Nguồn', addedBy: 'Người thêm', addedAt: 'Ngày thêm', matchingServers: 'Server khớp', broadPattern: 'mẫu quá rộng', remove: 'Gỡ', noRemove: 'không gỡ được', noPatterns: 'Chưa có mẫu nào: node không xin được host certificate theo hostname của server (chỉ còn cấu hình tĩnh policy.hosts).', description: 'Node của một server (có node_client) chỉ xin được host certificate cho đúng hostname của server nếu hostname đó khớp một mẫu dưới đây. Mẫu là tên chính xác hoặc glob theo nhãn. Không có mẫu nào thì nhánh này tắt; thay đổi có hiệu lực ngay.', adminPatterns: 'Mẫu do admin thêm: {{value}} (mẫu từ cấu hình CA không tính vào giới hạn).', matchingOnly: '{{count}} chỉ khớp mẫu này', configTitle: 'policy.host_allow trong file cấu hình CA: chỉ sửa được bằng file cấu hình rồi khởi động lại CA', sourceConfig: 'Cấu hình', sourceAdmin: 'Admin', addedNotice: 'Đã thêm mẫu {{pattern}}: {{servers}} server có node client đang khớp.', broadNotice: 'Mẫu rộng.', quotaFull: 'Đã đủ {{count}} mẫu do admin thêm: gỡ bớt mẫu không dùng hoặc gộp bằng mẫu rộng hơn.', hint: 'Chữ thường a-z, số, - . * ?; glob cần ít nhất 2 nhãn cố định. CA chuẩn hóa và kiểm tra lại. Mẫu mới mở rộng phạm vi hostname được cấp host certificate.', history: 'lịch sử thay đổi' },
        groups: { title: 'Nhóm server', create: 'Tạo nhóm', rename: 'Đổi tên', delete: 'Xóa', memberServers: 'Server thành viên', grants: 'Quyền', noGroups: 'Chưa có nhóm server nào.', noMembers: 'chưa có', noGrants: 'chưa có quyền', saveNotice: 'Đã lưu nhóm {{name}}.', description: 'Nhóm gom nhiều server để cấp quyền một lần. Quyền tính lúc xin chứng chỉ: thêm server vào nhóm là cấp quyền ngay; bớt server hoặc xóa nhóm là thu hồi.', name: 'Tên', createdBy: 'Tạo bởi', membersCount: '{{count}} server', otherMembers: 'và {{count}} server khác', grantsCount: '{{count}} quyền', noMemberServers: 'chưa có', noGroupGrants: 'chưa có quyền', deleteTitle: 'Xóa nhóm {{name}}', deleteConfirm: 'Xóa nhóm server {{name}} ({{count}} thành viên).', deleteResult: 'Đã xóa nhóm {{name}} và {{count}} quyền của nhóm.', renameNotice: 'Đổi tên không đổi quyền và không thu hồi gì.', memberHint: 'Nhóm mới chưa có quyền nào nên thêm thành viên lúc này chưa cấp gì.', initialMembers: 'Thành viên ban đầu (tùy chọn)', descriptionLabel: 'Mô tả (tùy chọn)' },
        serverDetail: { notFoundByName: 'Không còn server tên {{name}} (có thể đã bị xóa).', viewAudit: 'Xem log của server này', manageGrants: 'Quản lý quyền', deleteServer: 'Xóa server', connectionAddress: 'Địa chỉ kết nối', addressHint: 'Client nối tới địa chỉ này; host certificate vẫn ký hostname.', emptyAddress: 'trống (nối thẳng hostname)', description: 'Mô tả', empty: '-', nodeClient: 'Node client', createdUpdated: 'Tạo / cập nhật', accountsTitle: 'Account đăng nhập', accountsHint: 'Principal của mỗi account có dạng server:account. Bớt account sẽ xóa quyền của account đó và thu hồi cert đang chạy mang principal này.', removeAccountAria: 'Bớt account {{account}}', removeAccount: 'Bớt account', noAccounts: 'Chưa có account.', addAccount: 'Thêm account', grantsTitle: 'Quyền trên server này', noServerGrants: 'Chưa có quyền nào nhắm đúng server này.', grantsHintBefore: 'Chỉ gồm quyền nhắm đúng server này; quyền qua nhóm server hoặc tag phủ server xem ở', grantsHintAfter: '(lọc theo mục tiêu).', saved: 'Đã lưu thay đổi.', savedWithDetails: 'Đã lưu thay đổi. {{details}}', removeAccountTitle: 'Bớt account {{account}}', removedAccountPrefix: 'Đã bớt account {{accounts}}.', removeAccountPrompt: 'Bớt account {{account}} khỏi server {{server}}.', removeAccountRule1: 'Mọi quyền (grant) vào {{principal}} bị xóa.', removeAccountRule2: 'Mọi cert còn hạn mang principal {{principal}} bị thu hồi (đưa vào KRL) - người dùng đang đăng nhập bằng cert đó sẽ mất truy cập.', rotateTitle: 'Tạo lại secret của node {{node}}', securityWarning: 'Cảnh báo bảo mật', secretCreated: 'Đã tạo secret mới cho client {{node}}.', secretOnce: 'Secret chỉ hiện một lần: đóng hộp thoại này là mất, CA không lưu. Hãy cập nhật vào file secret của node trên server rồi khởi động lại sshtrust-node, hoặc tạo lệnh cài mới ở mục Cài node.', newClientSecret: 'Client secret mới', rotatePrompt: 'Tạo lại secret của client Keycloak {{node}} cho server {{server}} ({{hostname}}:{{port}}).', rotateRule1: 'Secret cũ mất hiệu lực NGAY.', rotateRule2: 'Node đang chạy trên server này sẽ ngừng đồng bộ với CA cho tới khi bạn cài lại hoặc cập nhật secret mới vào node.', rotateRule3: 'Mọi lệnh cài chưa dùng của server này bị hủy.', rotateRule4: 'Host certificate còn hạn do client này xin bị thu hồi ngay. Node xin cert mới ở lần gia hạn kế.', rotateRule5: 'Chỉ áp dụng cho client do SSHTrust tạo cho đúng server này; client tạo tay trên Keycloak sẽ bị CA từ chối. Cần quyền manage-clients trên Keycloak.', deleteTitle: 'Xóa server {{name}}', deletedPrefix: 'Đã xóa server {{name}}.', keycloakNotDeleted: 'Client Keycloak chưa được xóa: ', keycloakClient: 'Client Keycloak: ', deletePrompt: 'Xóa vĩnh viễn server {{name}} ({{hostname}}:{{port}}, môi trường {{environment}}).', deleteRule1: 'Toàn bộ quyền (grant) vào server này bị xóa ({{count}} quyền hiện có).', deleteRule2: 'Mọi cert còn hạn mang principal {{principal}} bị thu hồi (đưa vào KRL).', deleteRule3: 'Host certificate còn hạn mang hostname của server ({{hostname}}), hoặc do client node của nó xin, bị thu hồi ngay.', deleteRule4: 'Nếu client Keycloak {{node}} do SSHTrust tạo, nó cũng sẽ bị xóa theo.', deleteRule5: 'Không hoàn tác được; tên server có thể bị tạo lại nhưng quyền cũ không khôi phục.' },
      },
      groupDetail: {
        crumb: 'Nhóm server', rename: 'Đổi tên', addServer: 'Thêm server', description: 'Mô tả', memberServers: 'Server thành viên', targetedGrants: 'Quyền nhắm nhóm', id: 'ID', createdAt: 'Tạo bởi / lúc', membersTitle: 'Server thành viên', server: 'Server', environment: 'Môi trường', remove: 'Bớt khỏi nhóm', emptyServers: 'Nhóm chưa có server nào.', grantsTitle: 'Quyền của nhóm', account: 'Account', grantedTo: 'Được cấp cho', expires: 'Hạn', reason: 'Lý do', never: 'không hết hạn', expired: 'hết hạn', emptyGrants: 'Chưa có quyền nào nhắm nhóm này.', manage: 'Quản lý quyền của nhóm này', manageHint: ' (thêm quyền: mục tiêu "Nhóm server").', saved: 'Đã lưu thay đổi.', removeTitle: 'Bớt {{server}} khỏi nhóm {{group}}', removeLabel: 'Bớt khỏi nhóm', removeResult: 'Đã bớt {{server}} khỏi nhóm.', notInGroup: 'Server không còn trong nhóm (có thể đã bị bớt hoặc nhóm đã xóa).', removePrompt: 'Bớt server {{server}} ({{environment}}) khỏi nhóm {{group}}.', revokeRule: 'Server mất mọi quyền cấp qua nhóm này ({{count}} quyền): cert còn hạn mang principal {{principal}} theo các quyền đó bị THU HỒI (đưa vào KRL); phạm vi theo chủ thể (quyền nhóm/role/mọi người thu hồi cert của mọi người dùng).', directRule: 'Quyền cấp trực tiếp cho server hoặc qua nhóm/tag khác không bị ảnh hưởng.'
      },
      install: {
        loadingConfig: 'Đang tải cấu hình CA…', keycloakClient: 'Tạo client Keycloak', storeSecret: 'Đặt secret trên server', runInstall: 'Chạy lệnh cài', verifyGrant: 'Kiểm tra & cấp quyền', autoClient: 'Client Keycloak đã được tạo tự động', missingNodeClient: 'Server chưa có node_client (client Keycloak của node). Hãy đặt node_client trước.', editServer: 'Sửa server', sessionHint: 'Bật tính năng tự tạo client Keycloak cho node và đặt public_url trên CA để dùng lệnh cài một dòng; dưới đây là hướng dẫn thủ công.', autoCreated: 'CA đã tạo client Keycloak {{client}} (confidential, chỉ service account, có mapper audience sshtrust-ca) cho server {{server}}. Client này sẽ bị xóa theo khi xóa server.', isolatedSecret: 'Mỗi server một client riêng: lộ secret của server này không ảnh hưởng server khác.', createClient: 'Trong Keycloak, tạo client {{client}} cho riêng server {{server}}:', clientAuth: 'Client authentication: bật (confidential).', serviceAccounts: 'Chỉ bật Service accounts roles; tắt Standard flow và Direct access grants.', audience: 'Thêm mapper Audience với giá trị sshtrust-ca (included in access token).', credentials: 'Vào tab Credentials và sao chép Client secret cho bước sau.', storeOnServer: 'Trên server {{hostname}}, lưu secret vào {{file}} (root, 0600). Lệnh dưới sẽ hỏi secret ở terminal, không hiển thị và không lưu vào history:', runSecret: 'Bước 1: chạy lệnh này trên server (sẽ hỏi secret)', saveSecret: 'Lưu secret', secretPrompt: 'Bước 2: khi lệnh hỏi Client secret:, dán secret dưới đây rồi nhấn Enter (không hiển thị khi dán).', secretOnce: 'Secret chỉ hiện một lần, đóng hộp thoại là mất; mất thì dùng Tạo lại secret ở trang server (secret cũ mất hiệu lực) hoặc tạo lệnh cài mới (dùng secret hiện tại).', secretLabel: 'Client secret', noPaste: 'Không dán secret vào lệnh cài, chat hay ticket.', commandNoSecret: ' Lệnh cài ở bước sau không chứa secret.', portalNoSecret: ' Portal cũng không hiển thị secret.', noPublicURL: 'CA chưa bật cài node: đặt public_url (CA_PUBLIC_URL trong .env) rồi chạy lại make up', runOnServer: 'Chạy trên server {{server}} (cần quyền sudo). Nên xem trước bằng dry-run, không thay đổi gì:', dryRun: '1. Xem trước (dry-run)', install: '2. Cài đặt', script: 'Script cài sshtrust-node, chạy như dịch vụ systemd, ghi drop-in sshd (tin cậy User CA, đồng bộ KRL và principals) và tự kiểm tra cấu hình sshd trước khi nạp lại. Gỡ cài đặt:', uninstall: 'Gỡ cài đặt (khi cần)', verifyNode: 'Kiểm tra node đã chạy và đồng bộ được với CA:', serviceStatus: 'Trạng thái dịch vụ', finishCA: 'Rồi hoàn tất phía CA:', account: 'Trên server, tạo sẵn account Unix tương ứng{{accounts}}: node chỉ ghi principals, không tạo user.', missingAccounts: ' Server chưa khai báo account nào: thêm ở mục "Account đăng nhập" của trang server.', grant: 'Cấp quyền cho người dùng tại', grantsLink: 'Quản lý quyền', grantDelay: '; quyền có hiệu lực trên server sau tối đa 1 phút (chu kỳ đồng bộ).', mismatch: 'Nếu log báo -server ... but the CA lists only [...], node_client đang gắn với server khác: sửa lại ở trang server.', back: 'Quay lại', next: 'Tiếp tục', done: 'Xong', nodeMissing: 'Server chưa có node_client (client Keycloak của node). Hãy đặt node_client trước.'
      },
      components: {
        close: 'Đóng', confirm: 'Xác nhận', done: 'Hoàn tất', processing: 'Đang xử lý…', reauth: 'Cần đăng nhập lại', signInAgain: 'Đăng nhập lại', copy: 'Sao chép', copied: 'Đã chép', show: 'Hiện', hide: 'Ẩn', copyFailed: 'Không sao chép được (trình duyệt chặn clipboard). Hãy chép thủ công.', chooseDevice: 'Tìm theo chủ, tên thiết bị hoặc dán ID (32 ký tự hex)', deviceList: 'Danh sách thiết bị', revokedDevice: 'Thiết bị đã bị thu hồi, không thể chọn', removeTag: 'Gỡ tag {{tag}}', addTag: 'Thêm tag', saveTag: 'Lưu tag', createServer: 'Tạo server', editServer: 'Sửa server {{name}}', createGroup: 'Tạo nhóm server', editGroup: 'Sửa nhóm {{name}}', save: 'Lưu', create: 'Tạo', addMembers: 'Thêm server', newSecret: 'Tạo lại secret', deleteDevice: 'Xoá hẳn thiết bị', removePattern: 'Gỡ mẫu hostname', change: 'Đổi', owner: 'chủ {{name}}', pendingDevice: 'Thiết bị đang chờ duyệt.', pendingDeviceNote: 'Quyền vẫn được tạo ngay.', unknownDevice: 'ID này không có trong danh sách thiết bị đã tải; CA sẽ từ chối nếu thiết bị không tồn tại hoặc đã bị thu hồi.', loadingDevices: 'Đang tải danh sách thiết bị…', loadDevicesError: 'Không tải được danh sách thiết bị: {{error}} Vẫn có thể dán ID thiết bị.', useId: 'Dùng ID', noMatchingDevices: 'Không có thiết bị khớp.', moreDevices: 'Còn {{count}} thiết bị nữa: gõ thêm để thu hẹp.', confirmDone: 'Thao tác đã thực hiện thành công.', typeToConfirm: 'Gõ {{text}} để xác nhận', revokeCerts: 'Đã thu hồi {{count}} chứng chỉ đang chạy (đưa vào KRL).', revokeHostCerts: 'Đã thu hồi {{count}} host certificate (KRL của Host CA).', cancel: 'Hủy', saveProgress: 'Đang lưu…', addProgress: 'Đang thêm…', noServers: 'Chưa có server nào.', removePatternTitle: 'Gỡ mẫu hostname', removePatternSuccess: 'Đã gỡ mẫu {{pattern}} khỏi host_allow.', onlyNewCerts: 'Chỉ ngăn cấp mới.', deleteGroup: 'Xóa nhóm', dangerousResult: 'Kết quả thao tác', signInElevated: 'Đăng nhập lấy quyền', elevatedHint: 'Mở cửa sổ Keycloak để đăng nhập bằng client nâng quyền, rồi tự chạy lại thao tác.', serverTagsTitle: 'Tag và nhóm server' },
    },
  },
  en: {
    translation: {
      app: {
        title: 'SSHTrust - Administration',
        admin: 'Administrator',
        primaryNav: 'Main navigation',
        breadcrumb: 'Breadcrumb',
      },
      language: {
        label: 'Language',
        vi: 'Tiếng Việt',
        en: 'English',
      },
      auth: {
        checking: 'Checking sign-in session…',
        redirecting: 'Redirecting to Keycloak to sign in…',
        signedOut: 'Signed out',
        signInAgain: 'Sign in again',
        signInFailed: 'Sign-in failed',
        retrySignIn: 'Try signing in again',
        noAccess: 'Access denied',
        notAdmin: 'Account {{username}} is not in the SSHTrust administrator group. Contact an administrator if you need access.',
        signOut: 'Sign out',
        reauthNotice: 'Re-authentication succeeded — perform the operation again.',
        closeNotice: 'Close notification',
        reauthRejected: 'The CA rejected the operation because the last sign-in is too old.',
        reauthPopup: 'A Keycloak window will open so you can sign in again. Your entered data will be kept; the operation continues after sign-in. Elevated access exists only briefly in this page memory.',
        reauthRedirect: 'You will be redirected to Keycloak to sign in again. Entered form data will not be kept; repeat the operation after returning.',
      },
      nav: {
        servers: 'Servers',
        serverGroups: 'Server groups',
        grants: 'Grants',
        users: 'Users',
        devices: 'Devices',
        certs: 'Certificates',
        hostAllow: 'Host certificates',
        audit: 'Access log',
      },
      common: {
        close: 'Close',
        retry: 'Retry',
        loading: 'Loading…',
        unknownError: 'An unknown error occurred.',
        invalidConfig: 'Invalid configuration',
        pageNotFound: 'Page not found.',
        notFound: 'Not found.',
        duplicate: 'Duplicate data.',
        caError: 'CA error (HTTP {{status}}).',
        caInvalidResponse: 'The CA returned an invalid response.',
        networkError: 'Could not connect to the CA. Check the network, CA URL, and CORS configuration.',
        retryable: 'Retry',
      },
      status: {
        pending: 'Pending approval',
        active: 'Active',
        revoked: 'Revoked',
        expired: 'Expired',
        disabled: 'Disabled',
      },
      errors: {
        reauth_required: 'This operation requires re-authentication. Sign in again, then retry.',
        unauthorized: 'The sign-in session expired or is invalid. Sign in again.',
        forbidden: 'You do not have permission to perform this operation.',
        device_not_found: 'No device with this ID was found. Select a device from the list again.',
        device_revoked: 'This device was revoked and cannot receive a grant. Select another device.',
        grant_duplicate_device: 'This device already has access to that server account (same server, account, and device).',
        keycloak_forbidden: 'The administrator account lacks the required Keycloak permission: {{needed}}. Ask a Keycloak administrator to grant it, then sign in again. CA detail: {{detail}}',
        keycloak_need_directory: 'the view-users role on the realm-management client',
        keycloak_need_clients: 'the manage-clients role on the realm-management client',
        auth_time_missing: 'The access token is missing the auth_time claim required by the CA. Ask an administrator to fix the portal client configuration. CA detail: {{detail}}',
        portal_token_overprivileged: 'The portal client token has unsafe realm-management permissions. Remove them from the portal client and grant them only to the elevated client. CA detail: {{detail}}',
        fallback: 'An error occurred. {{message}}',
      },
      codeErrors: {
        policy_denied: 'The operation was denied by policy.',
        bad_request: 'Invalid request.',
        not_found: 'Resource not found.',
        conflict: 'Data conflict.',
        internal: 'The CA encountered an internal error.',
      },
      portal: {
        search: 'Search', all: 'All', filter: 'Filter', view: 'View', add: 'Add', save: 'Save', delete: 'Delete', remove: 'Remove', cancel: 'Cancel', next: 'Next', previous: 'Previous', loadMore: 'Load more', loading: 'Loading…', noResults: 'No matching results.', noData: 'No data yet.', expired: 'expired', notExpired: 'does not expire', active: 'active', revoked: 'revoked', users: 'Users', device: 'Device', devices: 'Devices', server: 'Server', servers: 'Servers', account: 'Account', reason: 'Reason', createdBy: 'Created by', status: 'Status', time: 'Time', environment: 'Environment', name: 'Name', hostname: 'Hostname', certificate: 'Certificate', certificates: 'Certificates', details: 'Details', audit: 'Access log', dangerousConfirm: 'This is a dangerous operation. Review it carefully before confirming.', edit: 'Edit', page: 'Page {{page}}', count: '{{count}}',
      },
      pages: {
        servers: { title: 'Servers', create: 'Create server', searchPlaceholder: 'name, hostname, description, account…', noServers: 'No servers yet.', noMatch: 'No servers match the filter.', connected: 'connection:', unassigned: 'unassigned', filterTag: 'Filter by tag {{tag}}' },
        devices: { title: 'Devices', owner: 'Owner (exact username or subject)', deviceLog: 'View device log', approve: 'Approve', attest: 'Verify hardware', reattest: 'Re-verify hardware', revoke: 'Revoke', delete: 'Delete permanently', approveTitle: 'Approve device', revokeTitle: 'Revoke device', all: 'All', noMatch: 'No devices match the filter.', unknownOwner: 'unknown owner' },
        grants: { title: 'Grants', add: 'Add grant', byServer: 'By server', bySubject: 'By subject / target', delete: 'Delete grant', selectServer: '- select server -', noServer: 'Select a server to view the grant matrix (account × subject).', noGrants: 'No grants have been created.', noSubjectGrants: 'No grants for this subject.', noTargetGrants: 'No grants match this target.', subjectType: 'Type', target: 'Target', pageSize: 'Grants per page', expired: 'expired', grant: 'Grant access', deletedPrefix: 'Grant deleted.', noAccounts: 'This server has no accounts. Add an account on the server details page.', noServerGrants: 'No grants exist on this server.', noReason: 'no reason', cellTitle: '{{subject}}: {{reason}} - granted by {{createdBy}} at {{time}}. Click to delete.', expiresAt: 'until {{time}}', addAria: 'Grant {{subject}} to {{account}}', matrixLegend: '✓ = access granted (click to delete); + = not granted (click to add). Expired grants are dimmed.', matrixDescription: 'This matrix includes only grants targeting this server. Grants through server groups, tags, or "Everyone" are shown in the "By subject / target" tab.', firstGrant: 'Grant the first access', chooseSubjectType: 'Choose a subject type.', chooseSubjectBeforeName: 'Choose a subject type before entering a name.', subjectUser: 'User', subjectGroup: 'Group (Keycloak group)', subjectRole: 'Role (Keycloak realm role)', subjectDevice: 'Device', subjectEveryone: 'Everyone', accountTargetHint: 'account:server, or the account of every server in a group/tag', accountTarget: 'Account : Target', grantedTo: 'Granted to', subjectLabelGroup: 'Group name directly under /ssh/ (optional)', subjectLabelRole: 'Realm role name (optional)', subjectLabelUser: 'Username (optional)', subjectLabelDevice: 'Device ID, 32 hexadecimal characters (optional)', subjectLabelEveryone: 'Subject (no specific name)', subjectLabelAny: 'Subject (optional)', subjectPlaceholderAny: 'Leave empty to view every subject; choose a type to filter by exact name', subjectPlaceholderType: 'Leave empty to view every subject of this type', targetServer: 'One server', targetGroup: 'Server group', targetTag: 'Tag', serverGroup: 'Server group', allGroups: 'All groups', tag: 'Tag', allTags: 'All tags', userDescriptionBefore: 'Only direct grants for this username are shown. Grants assigned to the user\'s devices are filtered by "Device"; Keycloak group or role grants are shown on the', userPage: 'user page', userDescriptionAfter: '(active certificates) or by searching by group/role.', deviceDescription: 'Only grants assigned to this device are shown: only certificates for this exact device carry those principals.', everyoneDescription: 'Grants assigned to EVERY authenticated user. Not applicable to production servers, the root account, or sensitive principals.', expiredOnPage: '{{count}} expired on this page', noTypedGrants: 'No grants for {{subjectType}}.', noTypedTargetGrants: 'No grants for {{subjectType}} matching this target.', subjectShort: { user: 'users', group: 'groups', role: 'roles', device: 'devices', everyone: 'everyone' } },
        users: { title: 'Users', searchPlaceholder: 'username or subject', noUsers: 'No users found.', accessLog: 'Access log', allCerts: 'All certificates', revoke: 'Revoke user', unknownSub: 'unknown (the user has not registered a device)', directGrants: 'Direct grants', liveCerts: 'Active certificates', noGrants: 'No direct grants.', noCerts: 'No active certificates.', accessDescription: 'Only direct grants for this username and grants assigned to the user’s devices are shown. Keycloak group grants are evaluated when the CA receives a token; see active certificates below for effective access.', username: 'Username', subject: 'Subject', devices: 'Devices (active / total)', lastSeen: 'Last seen', directDevice: 'this device only', noExpiry: 'does not expire', sensitive: 'sensitive (MFA)', hardwareRequired: 'hardware key required', manage: 'Manage this user’s grants', deviceSection: 'Devices', noDevices: 'No devices.', revokeResult: 'Revoked all devices and certificates for {{username}}.', revokeConfirm: 'Revoke all devices and certificates for {{username}} (subjects: {{subs}}).', revokeRule1: 'All user devices become revoked; active certificates are added to the KRL.', revokeRule2: 'New SSH sessions using old certificates are blocked; the user must register a device again.', revokeRule3: 'The user’s grants are not deleted.' },
        certs: { title: 'Issued certificates', exactUser: 'User (exact)', serverName: 'Server (name)', activeOnly: 'Only active certificates', certLog: 'View certificate log', noMatch: 'No certificates match the filter.' },
        audit: { title: 'Access log (Audit)', refresh: 'Refresh', export: 'Export CSV', exporting: 'Exporting…', result: 'Result', range: 'Time range', from: 'From', toExclusive: 'To (exclusive)', actionGroup: 'Action groups (none = all)', lookup: 'Search', clear: 'Clear filters', noMatch: 'No events match the filter.', loaded: '{{count}} events loaded', more: ' (more available)', unverified: 'unverified', collapse: 'Collapse details', expand: 'View details', eventId: 'Event ID', targetObject: 'Target', actor: 'Actor', userSub: 'User subject', exportRows: '{{count}} rows exported.', truncated: 'Result truncated', continueExport: 'Export next part' },
        hostAllow: { title: 'Hostnames allowed for host certificates', addPattern: 'Add pattern', adding: 'Adding…', placeholder: '*.prod.evg.internal or ads3.evg.internal', pattern: 'Pattern', source: 'Source', addedBy: 'Added by', addedAt: 'Added at', matchingServers: 'Matching servers', broadPattern: 'pattern is broad', remove: 'Remove', noRemove: 'cannot remove', noPatterns: 'No patterns: nodes cannot request host certificates by server hostname (only static policy.hosts remains).', description: 'A server node (with node_client) may request a host certificate for exactly the server hostname when it matches one of these exact or label-based glob patterns. With no patterns this branch is disabled; changes take effect immediately.', adminPatterns: 'Patterns added by admins: {{value}} (CA configuration patterns do not count toward this limit).', matchingOnly: '{{count}} match this pattern only', configTitle: 'policy.host_allow in the CA configuration: edit the file and restart the CA', sourceConfig: 'Configuration', sourceAdmin: 'Admin', addedNotice: 'Added pattern {{pattern}}: {{servers}} server nodes match.', broadNotice: 'Broad pattern.', quotaFull: 'The limit of {{count}} admin patterns is reached: remove unused patterns or merge them into a broader pattern.', hint: 'Lowercase a-z, digits, and - . * ?; globs need at least two fixed labels. The CA normalizes and validates the pattern. A new pattern expands the host-certificate scope.', history: 'change history' },
        groups: { title: 'Server groups', create: 'Create group', rename: 'Rename', delete: 'Delete', memberServers: 'Member servers', grants: 'Grants', noGroups: 'No server groups yet.', noMembers: 'none', noGrants: 'no grants', saveNotice: 'Saved group {{name}}.', description: 'Group servers to grant access once. Access is evaluated when a certificate is requested: adding a server grants access immediately; removing a server or deleting the group revokes it.', name: 'Name', createdBy: 'Created by', membersCount: '{{count}} servers', otherMembers: 'and {{count}} other servers', grantsCount: '{{count}} grants', noMemberServers: 'none', noGroupGrants: 'no grants', deleteTitle: 'Delete group {{name}}', deleteConfirm: 'Delete server group {{name}} ({{count}} members).', deleteResult: 'Deleted group {{name}} and {{count}} grants.', renameNotice: 'Renaming does not change grants or revoke anything.', memberHint: 'A new group has no grants, so adding members now grants nothing.', initialMembers: 'Initial members (optional)', descriptionLabel: 'Description (optional)' },
        serverDetail: { notFoundByName: 'No server named {{name}} remains (it may have been deleted).', viewAudit: 'View this server\'s log', manageGrants: 'Manage grants', deleteServer: 'Delete server', connectionAddress: 'Connection address', addressHint: 'The client connects to this address; the host certificate is still signed for the hostname.', emptyAddress: 'empty (connect directly to hostname)', description: 'Description', empty: '-', nodeClient: 'Node client', createdUpdated: 'Created / updated', accountsTitle: 'Login accounts', accountsHint: 'Each account principal has the form server:account. Removing an account deletes its grants and revokes active certificates with that principal.', removeAccountAria: 'Remove account {{account}}', removeAccount: 'Remove account', noAccounts: 'No accounts.', addAccount: 'Add account', grantsTitle: 'Grants on this server', noServerGrants: 'No grants target this server.', grantsHintBefore: 'Only grants targeting this server are included; grants through server groups or tags are shown on the', grantsHintAfter: '(filtered by target).', saved: 'Changes saved.', savedWithDetails: 'Changes saved. {{details}}', removeAccountTitle: 'Remove account {{account}}', removedAccountPrefix: 'Removed account {{accounts}}.', removeAccountPrompt: 'Remove account {{account}} from server {{server}}.', removeAccountRule1: 'All grants to {{principal}} are deleted.', removeAccountRule2: 'All active certificates with principal {{principal}} are revoked (added to the KRL); users signed in with them lose access.', rotateTitle: 'Regenerate the secret for node {{node}}', securityWarning: 'Security warning', secretCreated: 'Created a new secret for client {{node}}.', secretOnce: 'The secret is shown only once: closing this dialog loses it, and the CA does not store it. Update the node secret file on the server and restart sshtrust-node, or create a new install command from Install node.', newClientSecret: 'New client secret', rotatePrompt: 'Regenerate the Keycloak client secret {{node}} for server {{server}} ({{hostname}}:{{port}}).', rotateRule1: 'The old secret becomes invalid IMMEDIATELY.', rotateRule2: 'The node running on this server stops synchronizing with the CA until you reinstall it or update its secret.', rotateRule3: 'All unused install commands for this server are cancelled.', rotateRule4: 'Active host certificates requested by this client are revoked immediately. The node requests a new certificate at the next renewal.', rotateRule5: 'This applies only to the client SSHTrust created for this server; a client created manually in Keycloak is rejected by the CA. The manage-clients permission is required.', deleteTitle: 'Delete server {{name}}', deletedPrefix: 'Deleted server {{name}}.', keycloakNotDeleted: 'Keycloak client was not deleted: ', keycloakClient: 'Keycloak client: ', deletePrompt: 'Permanently delete server {{name}} ({{hostname}}:{{port}}, environment {{environment}}).', deleteRule1: 'All grants to this server are deleted ({{count}} currently).', deleteRule2: 'All active certificates with principal {{principal}} are revoked (added to the KRL).', deleteRule3: 'Active host certificates for this server hostname ({{hostname}}), or requested by its node client, are revoked immediately.', deleteRule4: 'If the Keycloak client {{node}} was created by SSHTrust, it is deleted too.', deleteRule5: 'This cannot be undone; the server name can be recreated but its old grants are not restored.' },
      },
      groupDetail: {
        crumb: 'Server group', rename: 'Rename', addServer: 'Add server', description: 'Description', memberServers: 'Member servers', targetedGrants: 'Grants targeting group', id: 'ID', createdAt: 'Created by / at', membersTitle: 'Member servers', server: 'Server', environment: 'Environment', remove: 'Remove from group', emptyServers: 'This group has no servers.', grantsTitle: 'Group grants', account: 'Account', grantedTo: 'Granted to', expires: 'Expires', never: 'does not expire', expired: 'expired', emptyGrants: 'No grants target this group.', manage: 'Manage this group’s grants', manageHint: ' (add a grant with target "Server group").', saved: 'Changes saved.', removeTitle: 'Remove {{server}} from {{group}}', removeLabel: 'Remove from group', removeResult: 'Removed {{server}} from the group.', notInGroup: 'The server is no longer in the group (it may already have been removed or the group deleted).', removePrompt: 'Remove server {{server}} ({{environment}}) from group {{group}}.', revokeRule: 'The server loses all grants through this group ({{count}} grants): active certificates carrying principal {{principal}} from these grants are REVOKED (added to the KRL); subject-scoped grants revoke certificates for all affected users.', directRule: 'Direct grants to the server and grants through other groups/tags are unaffected.'
      },
      install: {
        loadingConfig: 'Loading CA configuration…', keycloakClient: 'Create Keycloak client', storeSecret: 'Store the secret on the server', runInstall: 'Run installation', verifyGrant: 'Verify and grant access', autoClient: 'Keycloak client was created automatically', missingNodeClient: 'The server has no node_client (the node Keycloak client). Set node_client first.', editServer: 'Edit server', sessionHint: 'Enable automatic node Keycloak client creation and set public_url on the CA to use the one-line install command; the manual guide is below.', autoCreated: 'The CA created Keycloak client {{client}} (confidential, service-account only, with the sshtrust-ca audience mapper) for server {{server}}. This client is deleted with the server.', isolatedSecret: 'Each server has its own client: exposing this server secret does not affect other servers.', createClient: 'In Keycloak, create client {{client}} specifically for server {{server}}:', clientAuth: 'Client authentication: enabled (confidential).', serviceAccounts: 'Enable only Service accounts roles; disable Standard flow and Direct access grants.', audience: 'Add an Audience mapper with value sshtrust-ca (included in the access token).', credentials: 'Open the Credentials tab and copy the Client secret for the next step.', storeOnServer: 'On server {{hostname}}, store the secret in {{file}} (root, 0600). The command asks for the secret in the terminal; it is not displayed or saved in history:', runSecret: 'Step 1: run this command on the server (it will ask for the secret)', saveSecret: 'Store secret', secretPrompt: 'Step 2: when the command asks for Client secret:, paste the secret below and press Enter (it is not shown while pasting).', secretOnce: 'The secret is shown only once; closing this dialog loses it. Use Regenerate secret on the server page (the old secret becomes invalid) or create a new install command.', secretLabel: 'Client secret', noPaste: 'Do not paste the secret into an install command, chat, or ticket.', commandNoSecret: ' The install command in the next step does not contain the secret.', portalNoSecret: ' The portal does not display the secret either.', noPublicURL: 'Node installation is not enabled on the CA: set public_url (CA_PUBLIC_URL in .env), then run make up again.', runOnServer: 'Run on server {{server}} (sudo required). Preview with a dry run first; it makes no changes:', dryRun: '1. Preview (dry run)', install: '2. Install', script: 'The script installs sshtrust-node as a systemd service, writes the sshd drop-in (trusting the User CA and syncing KRL/principals), and validates sshd before reloading it. To uninstall:', uninstall: 'Uninstall (when needed)', verifyNode: 'Verify that the node is running and synchronized with the CA:', serviceStatus: 'Service status', finishCA: 'Then finish on the CA:', account: 'On the server, create the corresponding Unix account{{accounts}}: the node writes principals but does not create users.', missingAccounts: ' The server has no accounts configured: add one under "Login accounts" on the server page.', grant: 'Grant access to users at', grantsLink: 'Manage grants', grantDelay: '; access takes effect on the server within one minute (the sync interval).', mismatch: 'If the log says -server ... but the CA lists only [...], node_client is attached to another server; fix it on the server page.', back: 'Back', next: 'Next', done: 'Done', nodeMissing: 'The server has no node_client (the node Keycloak client). Set node_client first.'
      },
      components: {
        close: 'Close', confirm: 'Confirm', done: 'Done', processing: 'Processing…', reauth: 'Sign in again required', signInAgain: 'Sign in again', copy: 'Copy', copied: 'Copied', show: 'Show', hide: 'Hide', copyFailed: 'Could not copy (the browser blocked clipboard access). Copy it manually.', chooseDevice: 'Search by owner, device name, or paste an ID (32 hexadecimal characters)', deviceList: 'Device list', revokedDevice: 'Device was revoked and cannot be selected', removeTag: 'Remove tag {{tag}}', addTag: 'Add tag', saveTag: 'Save tags', createServer: 'Create server', editServer: 'Edit server {{name}}', createGroup: 'Create server group', editGroup: 'Edit group {{name}}', save: 'Save', create: 'Create', addMembers: 'Add servers', newSecret: 'Regenerate secret', deleteDevice: 'Delete device permanently', removePattern: 'Remove hostname pattern', change: 'Change', owner: 'owner {{name}}', pendingDevice: 'Device is pending approval.', pendingDeviceNote: 'The grant is still created immediately.', unknownDevice: 'This ID is not in the loaded device list; the CA will reject it if the device does not exist or was revoked.', loadingDevices: 'Loading devices…', loadDevicesError: 'Could not load devices: {{error}} You can still paste a device ID.', useId: 'Use ID', noMatchingDevices: 'No matching devices.', moreDevices: '{{count}} more devices: type more to narrow the list.', confirmDone: 'The operation completed successfully.', typeToConfirm: 'Type {{text}} to confirm', revokeCerts: 'Revoked {{count}} active certificates (added to the KRL).', revokeHostCerts: 'Revoked {{count}} host certificates (Host CA KRL).', cancel: 'Cancel', saveProgress: 'Saving…', addProgress: 'Adding…', noServers: 'No servers yet.', removePatternTitle: 'Remove hostname pattern', removePatternSuccess: 'Removed pattern {{pattern}} from host_allow.', onlyNewCerts: 'Only prevents new issuance.', deleteGroup: 'Delete group', dangerousResult: 'Operation result', signInElevated: 'Sign in for elevated access', elevatedHint: 'Open a Keycloak window to sign in with the elevated client, then the operation will run again.', serverTagsTitle: 'Tags and server groups',
      },
    },
  },
} as const;

export type SupportedLanguage = keyof typeof resources;
export const SUPPORTED_LANGUAGES: readonly SupportedLanguage[] = ['vi', 'en'];
export const LANGUAGE_STORAGE_KEY = 'sshtrust.language';

function normalizeLanguage(value: string | null | undefined): SupportedLanguage | null {
  if (!value) return null;
  return value.toLowerCase().startsWith('vi') ? 'vi' : value.toLowerCase().startsWith('en') ? 'en' : null;
}

function readStoredLanguage(): SupportedLanguage | null {
  try {
    if (typeof window === 'undefined') return null;
    return normalizeLanguage(window.localStorage.getItem(LANGUAGE_STORAGE_KEY));
  } catch {
    return null;
  }
}

function detectLanguage(): SupportedLanguage {
  const browserLanguage = typeof navigator === 'undefined' ? null : navigator.language;
  return readStoredLanguage() ?? normalizeLanguage(browserLanguage) ?? 'en';
}

export function setDocumentLanguage(language: SupportedLanguage): void {
  if (typeof document !== 'undefined') document.documentElement.lang = language;
}

export function initializeI18n(): SupportedLanguage {
  const language = detectLanguage();
  void i18n.init({
    resources,
    lng: language,
    fallbackLng: 'vi',
    supportedLngs: SUPPORTED_LANGUAGES,
    defaultNS: 'translation',
    interpolation: { escapeValue: false },
    initImmediate: false,
  });
  setDocumentLanguage(language);
  return language;
}

export async function changeLanguage(language: SupportedLanguage): Promise<void> {
  try {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, language);
  } catch {
    // Private browsing and storage-blocking browsers still get an in-memory switch.
  }
  await i18n.changeLanguage(language);
  setDocumentLanguage(language);
}

export function languageFromI18n(): SupportedLanguage {
  return normalizeLanguage(i18n.language) ?? 'en';
}

export default i18n;

declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: 'translation';
    resources: (typeof resources)['vi'];
  }
}

// Keep pure helpers usable in tests and non-React modules; main.tsx re-applies the explicit startup selection.
initializeI18n();
