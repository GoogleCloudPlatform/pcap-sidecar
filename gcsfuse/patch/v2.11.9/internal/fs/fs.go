--- fs.go
+++ fs_cloud_run_gen1.go
@@ -1358,7 +1358,8 @@
 	tmp := fs.inodes[id]
 	in, ok := tmp.(*inode.FileInode)
 	if !ok {
-		panic(fmt.Sprintf("inode %d is %T, wanted *inode.FileInode", id, tmp))
+		// panic(fmt.Sprintf("inode %d is %T, wanted *inode.FileInode", id, tmp))
+		return nil
 	}
 
 	return
@@ -1373,7 +1374,8 @@
 	tmp := fs.inodes[id]
 	in, ok := tmp.(*inode.SymlinkInode)
 	if !ok {
-		panic(fmt.Sprintf("inode %d is %T, wanted *inode.SymlinkInode", id, tmp))
+		// panic(fmt.Sprintf("inode %d is %T, wanted *inode.SymlinkInode", id, tmp))
+		return nil
 	}
 
 	return
@@ -2662,6 +2664,10 @@
 	in := fs.fileInodeOrDie(op.Inode)
 	fs.mu.Unlock()
 
+	if in == nil {
+		return nil
+	}
+
 	in.Lock()
 	defer in.Unlock()
 
