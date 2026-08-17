"""
- Đoạn code gây lỗi:
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        # Đọc dữ liệu token nhưng không kiểm tra chữ ký và thời hạn.
        payload = jwt.get_unverified_claims(token)
    except Exception:
        ...

- Dùng get_unverified_claims() không an toàn vì hàm này chỉ giải mã chuỗi Base64 của Payload mà không xác thực chữ ký và không kiểm tra thời gian hết hạn (exp), gây:
    + Giả mạo Token: Kẻ tấn công có thể dễ dàng sửa nội dung (sub) thành bất kỳ tên người dùng nào khác mà không cần biết SECRET_KEY
    + Bỏ qua thời gian hết hạn: Token đã hết hạn vẫn được chấp nhận bình thường
    + Thiếu kiểm tra trạng thái tài khoản: Tài khoản đã bị khóa/vô hiệu hóa vẫn truy cập được tài nguyên

- Mô tả test case:
    1. Token hợp lệ
        + Thao tác: Tạo token cho alice (active, chưa hết hạn). Gọi GET /users/me.
        + Kết quả mong đợi: 200 OK (Trả về thông tin alice)
        + Kết quả thực tế: 200 OK (Trả về thông tin alice)
    2. Token hết hạn
        + Thao tác: Gọi GET /issue-token/alice?expired=true. Dùng token này gọi GET /users/me.
        + Kết quả mong đợi: 401 Unauthorized (Token đã hết hạn)
        + Kết quả thực tế: 200 OK
    3. Tài khoản bị khóa
        + Thao tác: Gọi GET /issue-token/bob. Dùng token này gọi GET /users/me.
        + Kết quả mong đợi: 403 Forbidden (Tài khoản không hoạt động)
        + Kết quả thực tế: 200 OK
"""
# code sửa
from datetime import datetime, timedelta, timezone
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
import jwt

app = FastAPI()

SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}


@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):
    if username not in USERS:
        raise HTTPException(status_code=404, detail="User not found")

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials"
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception

    except jwt.PyJWKError:
        raise credentials_exception

    user = USERS.get(username)
    if user is None:
        raise credentials_exception

    if not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user"
        )

    return user


@app.get("/users/me")
def read_current_user(current_user: dict = Depends(get_current_user)):
    return current_user