package minimax

import "testing"

func TestIsExpiredToken(t *testing.T) {
	if IsExpiredToken("") {
		t.Fatal("空过期时间不应视为过期")
	}
	if IsExpiredToken("1999-01-01T00:00:00Z") == false {
		t.Fatal("过去时间应过期")
	}
	if IsExpiredToken("2999-01-01T00:00:00Z") {
		t.Fatal("未来时间不应过期")
	}
}

func TestLocalRecordParse(t *testing.T) {
	// ReadLocal 依赖文件系统，这里只验证 Home/AuthPath 布局
	if Home() == "" || AuthPath() == "" {
		t.Fatal("路径不能为空")
	}
}
